"""Mellum2 client: rate-limited chat calls, profile extraction and the cluster judge (spec 8.8, 6.4, 10.5, 10.6).

Nothing here raises to the caller. The API key is only used to build the Authorization header; it is never
logged, never part of an exception message and never written to the cache. Logs carry counters only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .model import Candidate, Cluster, FileInfo, JudgeResult, RepoProfile
from .util import Deadline, env, env_float, log

DEFAULT_URL = "https://tum-hackathon-api.labs.jb.gg"
DEFAULT_MODEL = "JetBrains/Mellum2.1-12B-A2.5B-Thinking"
PROFILE_KEYS = ("internal_zones", "internal_hosts", "public_exceptions", "own_cidrs", "own_ips",
                "external_hosts", "external_ips", "fictional_people")

BATCH_TARGET = 12          # items per request (spec: 8-15)
BATCH_MIN = 8
BATCH_MAX = 15
INPUT_CHARS = 8000         # ~2500 tokens of excerpt per request
LINE_WIDTH = 240
VALUE_WIDTH = 200


# --------------------------------------------------------------------------------------------- limiter

class _Bucket:
    """Continuously refilling token bucket; capacity and level are corrected from response headers."""

    def __init__(self, per_minute: float, now: float):
        self.cap = max(1.0, float(per_minute))
        self.level = self.cap
        self.last = now

    def refill(self, now: float) -> None:
        if now > self.last:
            self.level = min(self.cap, self.level + (now - self.last) * self.cap / 60.0)
        self.last = now

    def wait_for(self, cost: float) -> float:
        cost = min(cost, self.cap)
        if self.level >= cost:
            return 0.0
        return (cost - self.level) * 60.0 / self.cap


def _int_header(headers: dict, name: str) -> int | None:
    v = headers.get(name)
    if v is None:
        return None
    try:
        return int(float(str(v).strip()))
    except ValueError:
        return None


# --------------------------------------------------------------------------------------------- client

class Client:
    """Thread-safe chat client. ``enabled`` is False without MELLUM_KEY; every method then returns None."""

    def __init__(self, deadline: Deadline, sleep=None, clock=None):
        self.deadline = deadline
        self._sleep = sleep or time.sleep
        self._clock = clock or time.monotonic
        self.usage_tokens = 0
        self.margin = 5.0            # seconds kept free at the end of a running request's budget
        self.max_timeout = 120.0
        self.backoff = (2.0, 4.0)    # sleeps between the 3 attempts for 5xx / network errors
        self.enabled = False
        self.requests = 0
        try:
            self._key = env("MELLUM_KEY").strip()
            self.model = env("MELLUM_MODEL") or DEFAULT_MODEL
            self.url = self._endpoint(env("MELLUM_URL") or DEFAULT_URL)
            self.max_parallel = max(1, int(env_float("GATEWAY_MAX_PARALLEL", 2)))
            now = self._clock()
            self._lock = threading.Lock()
            self._sem = threading.Semaphore(self.max_parallel)
            self._rq = _Bucket(env_float("GATEWAY_RPM", 10), now)
            self._tk = _Bucket(env_float("GATEWAY_TPM", 50000), now)
            self._blocked_until = 0.0
            cache = env("GATEWAY_CACHE_DIR")
            self._cache = Path(cache) if cache else None
            self.enabled = bool(self._key)
        except Exception as exc:  # noqa: BLE001
            log(f"mellum client init failed: {type(exc).__name__}", "warn")
            self.enabled = False

    @staticmethod
    def _endpoint(base: str) -> str:
        base = base.strip().rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1"):
            return base + "/chat/completions"
        return base + "/v1/chat/completions"

    # ---- cache

    def _cache_path(self, prompt: str) -> Path | None:
        if self._cache is None:
            return None
        h = hashlib.sha256((self.model + prompt).encode("utf-8", "surrogateescape")).hexdigest()
        return self._cache / f"{h}.json"

    def _cache_get(self, prompt: str) -> str | None:
        try:
            p = self._cache_path(prompt)
            if p is not None and p.is_file():
                return json.loads(p.read_text("utf-8"))["text"]
        except Exception:  # noqa: BLE001
            pass
        return None

    def _cache_put(self, prompt: str, text: str) -> None:
        try:
            p = self._cache_path(prompt)
            if p is None or not text:
                return
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps({"text": text}), "utf-8")
            os.replace(tmp, p)
        except Exception:  # noqa: BLE001
            pass

    # ---- limiter

    def _acquire(self, cost_tokens: float) -> bool:
        """Block until one request and ``cost_tokens`` tokens are available. False when the deadline forbids it."""
        while True:
            with self._lock:
                now = self._clock()
                if now >= self.deadline.mellum_end:
                    return False
                self._rq.refill(now)
                self._tk.refill(now)
                wait = max(self._rq.wait_for(1.0), self._tk.wait_for(cost_tokens), self._blocked_until - now)
                if wait <= 0:
                    self._rq.level -= 1.0
                    self._tk.level -= min(cost_tokens, self._tk.cap)
                    return True
                if now + wait >= self.deadline.mellum_end:
                    return False
            self._sleep(min(wait, 30.0) + 0.01)

    def _update_limits(self, headers: dict, est_cost: float, used: int | None) -> None:
        with self._lock:
            now = self._clock()
            self._rq.refill(now)
            self._tk.refill(now)
            if used:  # settle the estimate against the real consumption
                self._tk.level = min(self._tk.cap, self._tk.level + est_cost - used)
            for bucket, kind in ((self._rq, "requests"), (self._tk, "tokens")):
                lim = _int_header(headers, f"x-ratelimit-limit-{kind}")
                rem = _int_header(headers, f"x-ratelimit-remaining-{kind}")
                if lim and lim > 0:
                    bucket.cap = float(lim)
                    bucket.level = min(bucket.level, bucket.cap)
                if rem is not None and rem >= 0:
                    bucket.level = min(bucket.level, float(rem))

    # ---- one HTTP attempt

    def _http(self, prompt: str, max_tokens: int):
        """-> (status, body_bytes, headers). status 0 = network error / timeout, -1 = no time left."""
        timeout = min(self.max_timeout, self.deadline.finalize_at - self._clock() - self.margin)
        if timeout < 1.0:
            return -1, b"", {}
        payload = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": int(max_tokens),
        }).encode("utf-8")
        req = urllib.request.Request(self.url, data=payload, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self._key,
            "User-Agent": "airgap-gateway/1.0",
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
                return resp.status, body, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            try:
                body = e.read()
            except Exception:  # noqa: BLE001
                body = b""
            return e.code, body, {k.lower(): v for k, v in (e.headers or {}).items()}
        except Exception as exc:  # noqa: BLE001  URLError, timeout, reset ... (message may hold the URL: drop it)
            log(f"mellum network error: {type(exc).__name__}", "warn")
            return 0, b"", {}

    @staticmethod
    def _parse_body(body: bytes) -> tuple[str, int]:
        """-> (visible answer text, total tokens). '' means an empty answer."""
        try:
            data = json.loads(body.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return "", 0
        used = 0
        try:
            u = data.get("usage") or {}
            used = int(u.get("total_tokens") or (int(u.get("prompt_tokens") or 0) + int(u.get("completion_tokens") or 0)))
        except Exception:  # noqa: BLE001
            used = 0
        text = ""
        try:
            content = data["choices"][0]["message"].get("content")
            if isinstance(content, list):
                content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
            text = content if isinstance(content, str) else ""
        except Exception:  # noqa: BLE001
            text = ""
        return _strip_thinking(text), used

    # ---- public call

    def complete(self, prompt: str, max_tokens: int) -> str | None:
        """Answer text ('' = empty answer, None = no answer at all: error, limit or deadline). Never raises."""
        if not self.enabled:
            return None
        try:
            return self._complete(prompt, int(max_tokens))
        except Exception as exc:  # noqa: BLE001
            log(f"mellum complete failed: {type(exc).__name__}", "warn")
            return None

    def _complete(self, prompt: str, max_tokens: int) -> str | None:
        cached = self._cache_get(prompt)
        if cached is not None:
            return cached
        est = len(prompt) / 3.0 + max_tokens
        failures = 0
        throttled = 0
        while True:
            with self._sem:
                if not self._acquire(est):
                    return None
                self.requests += 1
                status, body, headers = self._http(prompt, max_tokens)
            if status == -1:
                return None
            if status == 200:
                text, used = self._parse_body(body)
                with self._lock:
                    self.usage_tokens += used
                self._update_limits(headers, est, used)
                self._cache_put(prompt, text)
                return text
            self._update_limits(headers, est, None)
            if status == 429:
                throttled += 1
                try:
                    wait = float(str(headers.get("retry-after", "")).strip())
                except ValueError:
                    wait = 5.0
                wait = min(max(wait, 0.5), 60.0)
                log(f"mellum 429 retry_after={wait:.1f}s", "info")
                with self._lock:
                    now = self._clock()
                    if throttled > 6 or now + wait >= self.deadline.mellum_end:
                        return None
                    self._blocked_until = max(self._blocked_until, now + wait)
                continue
            if status == 0 or status >= 500:
                failures += 1
                log(f"mellum attempt {failures} failed status={status}", "warn")
                if failures >= 3:
                    return None
                delay = self.backoff[min(failures - 1, len(self.backoff) - 1)]
                if self._clock() + delay >= self.deadline.mellum_end:
                    return None
                self._sleep(delay)
                continue
            log(f"mellum http {status}", "warn")   # 4xx other than 429: retrying will not help
            return None

    def ask(self, prompt: str, max_tokens: int) -> str | None:
        """complete() plus the empty-answer policy: one retry with 1.5x max_tokens. '' if still empty."""
        text = self.complete(prompt, max_tokens)
        if text == "":
            text = self.complete(prompt, int(max_tokens * 1.5))
        return text


def _strip_thinking(text: str) -> str:
    """Drop <think> blocks. An unterminated block means the budget ran out while thinking -> empty."""
    if "</think>" in text:
        text = text.rsplit("</think>", 1)[1]
    elif "<think>" in text:
        return ""
    return text.strip()


# --------------------------------------------------------------------------------------------- profile

_PROFILE_PROMPT = """You read policy sentences collected from the documentation and comments of a software repository.
Extract what they say about network addresses and people, as one JSON object with exactly these keys, each a list of strings:
  "internal_zones": DNS zones / domain suffixes the text declares as internal or private to the organisation
  "internal_hosts": single host names declared internal
  "public_exceptions": hosts or sub-domains declared public, even inside an internal zone (public websites, third-party services)
  "own_cidrs": address blocks (CIDR) that belong to the organisation
  "own_ips": single IP addresses that belong to the organisation
  "external_hosts": hosts run by others (partners, SaaS, mirrors)
  "external_ips": IP addresses run by others
  "fictional_people": names the text calls made-up, invented, fictional or test data
Rules: copy every entity exactly as written in the text. Never invent entities. Use [] when the text says nothing.
Answer with the JSON object only, no explanation.

TEXT:
"""


def extract_profile(client: Client, policy_text: str) -> dict | None:
    """One request that structures the policy sentences. None when disabled, empty or unparseable."""
    try:
        if client is None or not client.enabled or not (policy_text or "").strip():
            return None
        prompt = _PROFILE_PROMPT + policy_text[:14000]
        text = client.ask(prompt, 3000)
        return parse_profile(text or "")
    except Exception as exc:  # noqa: BLE001
        log(f"extract_profile failed: {type(exc).__name__}", "warn")
        return None


def parse_profile(text: str) -> dict | None:
    """Tolerant JSON extraction: code fences, prose before/after, first dict that looks like the schema."""
    dec = json.JSONDecoder()
    pos = 0
    while True:
        i = text.find("{", pos)
        if i < 0:
            return None
        try:
            obj, _ = dec.raw_decode(text[i:])
        except ValueError:
            pos = i + 1
            continue
        if isinstance(obj, dict) and any(k in obj for k in PROFILE_KEYS):
            out = {}
            for k in PROFILE_KEYS:
                v = obj.get(k, [])
                if isinstance(v, str):
                    v = [v]
                out[k] = [x.strip() for x in v if isinstance(x, str) and x.strip()] if isinstance(v, list) else []
            return out
        pos = i + 1


# --------------------------------------------------------------------------------------------- judge prompt

_HEAD = """You review values found in a software repository before the repository is sent to an outside party.
For every numbered candidate decide: SECRET or SAFE.
SECRET = real credential (password, API key, token, private key material), internal host, internal or company-owned IP address,
personal data of a real person (private e-mail, phone number, home address, IBAN).
SAFE = hash or checksum, version, date, ID, placeholder or template, well-known public example value, public service or host,
generic network (localhost, private range written as a CIDR), role mailbox, fictional or declared test person, identifier,
file path, harmless text. The shape of a value does not decide; the context does.
Keep in mind:
- Credentials in tests, fixtures, examples and documentation count as SECRET too. Only placeholders (changeme, xxxx, <password>,
  ${VAR}), dictionary words used as dummy text and well-known public sample values are SAFE.
- Names can be deliberately harmless (ident, ref, proof, blob, tag, build). A long random mixed-case alphanumeric value assigned to
  such a key in a config file is SECRET unless the context shows it is a hash, checksum, public ID or a protocol test vector.
- A host with an infrastructure name (db, vault, kibana, registry, ci ...) on a company domain that is not a well-known public
  service is internal -> SECRET, especially when the same URL carries a token or password.

EXAMPLES (invented):
1. `db_pass = "Qm7!vR2zLp9x"` value «Qm7!vR2zLp9x» -> SECRET (real-looking password, no placeholder or hash context)
2. `GIT_COMMIT = "9be41c07d2"` value «9be41c07d2» -> SAFE (commit hash)
3. `api_key = "${VENDOR_API_KEY}"` value «${VENDOR_API_KEY}» -> SAFE (template placeholder)
4. `secret_file = "/etc/app/token.txt"` value «/etc/app/token.txt» -> SAFE (metadata under a credential name: path)
5. `upstream = "build7.corp.example-internal.test"` where the repo context lists example-internal.test as internal -> SECRET (internal host)
6. `proxy = "relay.public-saas.example"` described as a third-party service -> SAFE (public host)
7. `notify = "ops-desk@company.example"` value «ops-desk@company.example» -> SAFE (role mailbox); `owner_mail = "karl.brandt@gmail.example"` for a real employee -> SECRET
8. `trusted = "10.44.8.0/24"` where the repo context says 10.44.8.0/24 is the company network -> SECRET; `allow = "172.16.0.0/12"` -> SAFE (generic private range)
9. `'password' => 'kqzvbw',` in a test fixture, value «kqzvbw» -> SECRET (short random password; tests hold real credentials too)
10. `partner_ref: hT3kV9qLm2ZxW8nB4cR7yPf6` in a YAML config -> SECRET (random key behind a harmless name); `expected_digest: 5f1c0e9a7b42d8e36f1c0e9a7b42d8e3` -> SAFE (checksum)

"""

_TAIL = """Answer with exactly one line per candidate, in the form "<n>: SECRET" or "<n>: SAFE", and nothing else.
Only if the excerpt contains an obvious secret that is not in the candidate list, you may add afterwards a line
"+ L<line>: <value>" with the value copied exactly from that line."""


def _short(v: str, width: int = VALUE_WIDTH) -> str:
    return v if len(v) <= width else v[:width] + "..."


def _profile_block(profile: RepoProfile | None) -> str:
    if profile is None:
        return "REPO CONTEXT: none"
    parts = []
    spec = (("internal zones", profile.internal_zones | profile.internal_hosts),
            ("public exceptions", profile.public_exceptions),
            ("company networks", profile.own_cidrs | profile.own_ips),
            ("company domains", profile.org_domains),
            ("fictional people", profile.fictional_people))
    for label, vals in spec:
        out, used = [], 0
        for v in sorted(vals):
            if used + len(v) > 260 or len(out) >= 12:
                break
            out.append(v)
            used += len(v) + 2
        if out:
            parts.append(f"{label}: {', '.join(out)}")
    return "REPO CONTEXT: " + (" | ".join(parts) if parts else "none")


class _Item:
    __slots__ = ("cluster", "reps", "file")

    def __init__(self, cluster: Cluster, reps: list[Candidate]):
        self.cluster = cluster
        self.reps = reps
        self.file = reps[0].file


def _excerpt(fi: FileInfo, wanted: dict[int, int], radius: int) -> tuple[str, list[tuple[int, int]]]:
    """Merged +-radius windows around the wanted lines (line -> column). Returns text and the covered ranges."""
    nlines = len(fi.line_starts)
    ranges: list[list[int]] = []
    for ln in sorted(wanted):
        lo, hi = max(1, ln - radius), min(nlines, ln + radius)
        if ranges and lo <= ranges[-1][1] + 1:
            ranges[-1][1] = max(ranges[-1][1], hi)
        else:
            ranges.append([lo, hi])
    out = []
    for k, (lo, hi) in enumerate(ranges):
        if k:
            out.append("  ...|")
        for n in range(lo, hi + 1):
            t = fi.line_text(n)
            if len(t) > LINE_WIDTH:
                col = wanted.get(n)
                start = max(0, col - 1 - 60) if col else 0
                seg = t[start:start + LINE_WIDTH]
                t = ("..." if start else "") + seg + ("..." if start + LINE_WIDTH < len(t) else "")
            out.append(f"{n:>5}| {t}")
    return "\n".join(out), [(a, b) for a, b in ranges]


class _Prompt:
    """Built prompt plus what the answer parser needs to validate '+' lines."""

    def __init__(self):
        self.text = ""
        self.items: list[_Item] = []                                  # index n-1
        self.windows: list[tuple[str, list[tuple[int, int]]]] = []    # (file, ranges)


def _build_prompt(items: list[_Item], files: dict[str, FileInfo], profile: RepoProfile | None) -> _Prompt:
    p = _Prompt()
    p.items = items
    groups: list[tuple[str, list[_Item]]] = []
    for it in items:
        if groups and groups[-1][0] == it.file:
            groups[-1][1].append(it)
        else:
            groups.append((it.file, [it]))
    per_section = max(1500, INPUT_CHARS // max(1, len(groups)))
    sections = []
    n = 0
    for rel, its in groups:
        fi = files.get(rel)
        wanted: dict[int, int] = {}
        for it in its:
            for c in it.reps:
                if c.file == rel and c.line > 0:
                    wanted.setdefault(c.line, c.col)
        body, ranges = "", []
        if fi is not None and wanted:
            for radius in (10, 6, 3, 1, 0):
                body, ranges = _excerpt(fi, {k: v for k, v in wanted.items() if k <= len(fi.line_starts)}, radius)
                if len(body) <= per_section:
                    break
        p.windows.append((rel, ranges))
        fmt = f"{fi.fmt}, role: {fi.role}" if fi is not None else "unknown"
        lines = [f"FILE: {rel} ({fmt})", "EXCERPT:", body or "  (not available)", "CANDIDATES:"]
        for it in its:
            n += 1
            first = it.reps[0]
            s = f"[{n}] L{first.line} value «{_short(first.value)}» kind={first.kind}"
            if first.decoded:
                s += f" decoded=«{_short(first.decoded)}»"
            for c in it.reps[1:]:
                where = f"L{c.line}" if c.file == rel else f"{c.file}:L{c.line}"
                s += f"; also «{_short(c.value, 80)}» ({where})"
            lines.append(s)
        sections.append("\n".join(lines))
    p.text = _HEAD + _profile_block(profile) + "\n\n" + "\n\n".join(sections) + "\n\n" + _TAIL
    return p


# --------------------------------------------------------------------------------------------- answer parser

_VERDICT = re.compile(r"^\s*[\[(]?(\d+)[\])]?\s*[:\-.)]\s*\**\s*(SECRET|SAFE)\b", re.I)
_PLUS = re.compile(r"^\s*\+\s*(?:L\.?|Z\.?|line\s*)?(\d+)\s*[:\-]\s*(.+?)\s*$", re.I)


def parse_answer(text: str, n_items: int) -> tuple[dict[int, str], list[tuple[int, str]]]:
    """-> ({item number -> SECRET|SAFE}, [(line, value)] from '+' lines). Contradictions resolve to SECRET."""
    seen: dict[int, set[str]] = {}
    plus: list[tuple[int, str]] = []
    for raw in text.splitlines():
        m = _VERDICT.match(raw)
        if m:
            k = int(m.group(1))
            if 1 <= k <= n_items:
                seen.setdefault(k, set()).add(m.group(2).upper())
            continue
        m = _PLUS.match(raw)
        if m:
            val = m.group(2).strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'`":
                val = val[1:-1]
            elif len(val) >= 2 and val[0] == "«" and val[-1] == "»":
                val = val[1:-1]
            if val:
                plus.append((int(m.group(1)), val))
    verdicts = {k: ("SECRET" if "SECRET" in v else "SAFE") for k, v in seen.items()}
    return verdicts, plus


# --------------------------------------------------------------------------------------------- batching

def _make_batches(items: list[_Item]) -> list[list[_Item]]:
    """Deterministic batches. Per file: balanced chunks of at most BATCH_MAX (target 12). Chunks smaller than
    BATCH_MIN are packed together (in priority order) so that few requests are needed."""
    order: list[str] = []
    by_file: dict[str, list[_Item]] = {}
    for it in items:
        if it.file not in by_file:
            by_file[it.file] = []
            order.append(it.file)
        by_file[it.file].append(it)
    full: list[list[_Item]] = []
    small: list[list[_Item]] = []
    for rel in order:
        its = by_file[rel]
        k = -(-len(its) // BATCH_TARGET)
        if len(its) > BATCH_MAX:
            base, extra = divmod(len(its), k)
            chunks, pos = [], 0
            for j in range(k):
                size = base + (1 if j < extra else 0)
                chunks.append(its[pos:pos + size])
                pos += size
        else:
            chunks = [its]
        for ch in chunks:
            (full if len(ch) >= BATCH_MIN else small).append(ch)
    packed: list[list[_Item]] = []
    cur: list[_Item] = []
    for ch in small:
        if cur and len(cur) + len(ch) > BATCH_MAX:
            packed.append(cur)
            cur = []
        cur = cur + ch
        if len(cur) >= BATCH_TARGET:
            packed.append(cur)
            cur = []
    if cur:
        packed.append(cur)
    batches = full + packed
    rank = {id(it): i for i, it in enumerate(items)}
    batches.sort(key=lambda b: min(rank[id(x)] for x in b))      # most urgent batch first
    return batches


def _max_tokens(n: int) -> int:
    return 350 * n + 800


# --------------------------------------------------------------------------------------------- judge

def judge(client: Client, clusters: list[Cluster], cands: list[Candidate], files: dict[str, FileInfo],
          profile: RepoProfile) -> JudgeResult:
    """Ask Mellum2 about the clusters (already sorted by priority). Only clear verdicts are returned."""
    res = JudgeResult()
    try:
        if client is None or not client.enabled or not clusters:
            return res
        start_usage = client.usage_tokens
        by_id = {c.id: c for c in cands}
        items: list[_Item] = []
        for cl in clusters:
            ids = list(cl.representatives) or list(cl.members[:3])
            reps = [by_id[i] for i in ids[:3] if i in by_id]
            if not reps:
                reps = [by_id[i] for i in cl.members[:3] if i in by_id]
            if reps:
                items.append(_Item(cl, reps))
        batches = _make_batches(items)
        log(f"mellum judge items={len(items)} batches={len(batches)}")
        extras_seen: set[tuple[str, int, str]] = set()

        def run(batch: list[_Item]) -> tuple[dict[str, str], list[tuple[str, int, str]]]:
            return _run_batch(client, batch, files, profile)

        with ThreadPoolExecutor(max_workers=client.max_parallel) as pool:
            futures = [pool.submit(run, b) for b in batches]
            for fut in futures:
                try:
                    verdicts, extras = fut.result()
                except Exception as exc:  # noqa: BLE001
                    log(f"mellum batch failed: {type(exc).__name__}", "warn")
                    continue
                res.verdicts.update(verdicts)
                for e in extras:
                    if e not in extras_seen:
                        extras_seen.add(e)
                        res.extras.append(e)
        res.usage_tokens = client.usage_tokens - start_usage
        log(f"mellum judge verdicts={len(res.verdicts)} extras={len(res.extras)} tokens={res.usage_tokens} "
            f"requests={client.requests}")
    except Exception as exc:  # noqa: BLE001
        log(f"judge failed: {type(exc).__name__}", "warn")
    return res


def _run_batch(client: Client, batch: list[_Item], files: dict[str, FileInfo], profile: RepoProfile,
               depth: int = 0) -> tuple[dict[str, str], list[tuple[str, int, str]]]:
    if not batch:
        return {}, []
    prompt = _build_prompt(batch, files, profile)
    mt = _max_tokens(len(batch))
    text = client.complete(prompt.text, mt)
    if text == "":                                       # thinking ate max_tokens: one retry with 1.5x
        text = client.complete(prompt.text, int(mt * 1.5))
    if text == "":
        if len(batch) > 1 and depth < 6:                 # still empty: halve the batch
            half = len(batch) // 2
            v1, e1 = _run_batch(client, batch[:half], files, profile, depth + 1)
            v2, e2 = _run_batch(client, batch[half:], files, profile, depth + 1)
            v1.update(v2)
            return v1, e1 + e2
        return {}, []
    if text is None:
        return {}, []
    nums, plus = parse_answer(text, len(batch))
    verdicts = {batch[k - 1].cluster.key: v for k, v in nums.items()}
    return verdicts, _verify_extras(plus, prompt, files)


def _verify_extras(plus: list[tuple[int, str]], prompt: _Prompt, files: dict[str, FileInfo]) -> list[tuple[str, int, str]]:
    """Keep a '+' line only if its value stands verbatim on that line of a file shown in the excerpt."""
    out = []
    for line, value in plus:
        for rel, ranges in prompt.windows:
            if not any(a <= line <= b for a, b in ranges):
                continue
            fi = files.get(rel)
            if fi is None or line > len(fi.line_starts):
                continue
            if value in fi.line_text(line):
                out.append((rel, line, value))
                break
    return out
