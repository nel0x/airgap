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

# Measured on the live model with invented cases: the answer quality comes from the model's thinking, not from
# context. Surrounding lines and few-shot examples made verdicts worse and thinking longer; a compact rule text
# plus the candidate's own line gave 29/29 at ~220 tokens per verdict (the old prompt needed ~1500).
BATCH_MAX = 8              # items per thinking request: measured ~700 tokens per hard verdict, ~300 tokens/s
NOTHINK_BATCH = 40         # items per request without thinking (~1 s, ~55 tokens per verdict, less accurate)
THINK_REQUEST_S = 20.0     # measured: ~700 tokens per hard value at ~300 tokens/s, 8 values per request
REQUESTS_PER_MIN = 5.0     # planning value: 5 thinking requests of ~6k tokens stay near 30k tokens per minute
TPM_SHARE = 0.6            # use at most this share of the key's tokens-per-minute limit (GATEWAY_TPM_SHARE)
PROFILE_CHARS = 8000       # policy text sent with the profile call (~2000 tokens)
LINE_WIDTH = 200
VALUE_WIDTH = 120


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
    except (ValueError, OverflowError):        # "inf" for "unlimited" must not cost the answer it came with
        return None


def _scoped_header(headers: dict, what: str, kind: str) -> int | None:
    """Smallest value over all scopes. The proxy sends x-ratelimit-<scope>-<what>-<kind> with the scopes api_key,
    team_member and team; the plain OpenAI name x-ratelimit-<what>-<kind> is accepted too."""
    best = None
    for name in headers:
        low = name.lower()
        if low.startswith("x-ratelimit-") and low.endswith(f"-{what}-{kind}") or low == f"x-ratelimit-{what}-{kind}":
            v = _int_header(headers, name)
            if v is not None and (best is None or v < best):
                best = v
    return best


# --------------------------------------------------------------------------------------------- client

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would turn the POST into a GET without body and send the key to wherever it points: a 3xx
    answer is reported as a failed request instead (no verdict, the candidates are masked)."""

    def redirect_request(self, *args, **kwargs):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)      # keeps the default handlers (HTTPS_PROXY included)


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
        self.tpm_share = TPM_SHARE
        self.nothink_ok = True       # False once the server rejected the request parameter that switches thinking off
        try:
            self._key = env("MELLUM_KEY").strip()
            self.model = env("MELLUM_MODEL") or DEFAULT_MODEL
            self.url = self._endpoint(env("MELLUM_URL") or DEFAULT_URL)
            self.max_parallel = max(1, int(env_float("GATEWAY_MAX_PARALLEL", 2)))
            now = self._clock()
            self._lock = threading.Lock()
            self._sem = threading.Semaphore(self.max_parallel)
            self.tpm_share = min(1.0, max(0.1, env_float("GATEWAY_TPM_SHARE", TPM_SHARE)))
            self._rq = _Bucket(env_float("GATEWAY_RPM", 10), now)
            self._tk = _Bucket(env_float("GATEWAY_TPM", 50000) * self.tpm_share, now)
            # start half full: a full bucket plus one minute of refill would allow twice the share in minute one
            self._tk.level = self._tk.cap * 0.5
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

    def _cache_path(self, prompt: str, think: bool = True) -> Path | None:
        if self._cache is None:
            return None
        h = hashlib.sha256((self.model + ("" if think else "\0nothink\0") + prompt).encode("utf-8", "surrogateescape")).hexdigest()
        return self._cache / f"{h}.json"

    def _cache_get(self, prompt: str, think: bool = True) -> str | None:
        try:
            p = self._cache_path(prompt, think)
            if p is not None and p.is_file():
                return json.loads(p.read_text("utf-8"))["text"]
        except Exception:  # noqa: BLE001
            pass
        return None

    def _cache_put(self, prompt: str, text: str, think: bool = True) -> None:
        try:
            p = self._cache_path(prompt, think)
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
                lim = _scoped_header(headers, "limit", kind)
                rem = _scoped_header(headers, "remaining", kind)
                share = self.tpm_share if kind == "tokens" else 1.0
                if lim and lim > 0:
                    bucket.cap = float(lim) * share
                    bucket.level = min(bucket.level, bucket.cap)
                if rem is not None and rem >= 0:
                    reserve = float(lim) * (1.0 - share) if lim and lim > 0 else 0.0   # the part we never touch
                    bucket.level = min(bucket.level, max(0.0, float(rem) - reserve))

    # ---- one HTTP attempt

    def _http(self, prompt: str, max_tokens: int, think: bool = True):
        """-> (status, body_bytes, headers). status 0 = network error / timeout, -1 = no time left."""
        timeout = min(self.max_timeout, self.deadline.finalize_at - self._clock() - self.margin)
        if timeout < 1.0:
            return -1, b"", {}
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": int(max_tokens),
        }
        if not think:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        payload = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.url, data=payload, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self._key,
            "User-Agent": "airgap-gateway/1.0",
        })
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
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

    @staticmethod
    def _body_stats(body: bytes) -> str:
        """Counters of one response for the debug log (numbers and the finish reason only)."""
        try:
            data = json.loads(body.decode("utf-8", "replace"))
            u = data.get("usage") or {}
            fin = str((data.get("choices") or [{}])[0].get("finish_reason") or "?")[:12]
            return f"out={int(u.get('completion_tokens') or 0)} finish={fin}"
        except Exception:  # noqa: BLE001
            return "out=? finish=?"

    # ---- public call

    def complete(self, prompt: str, max_tokens: int, think: bool = True) -> str | None:
        """Answer text ('' = empty answer, None = no answer at all: error, limit or deadline). Never raises.
        think=False asks the model to answer without its thinking phase (much cheaper, less accurate)."""
        if not self.enabled:
            return None
        try:
            return self._complete(prompt, int(max_tokens), think)
        except Exception as exc:  # noqa: BLE001
            log(f"mellum complete failed: {type(exc).__name__}", "warn")
            return None

    def _complete(self, prompt: str, max_tokens: int, think: bool = True) -> str | None:
        cached = self._cache_get(prompt, think)
        if cached is not None:
            return cached
        est = len(prompt) / 3.0 + max_tokens * (EXPECTED_SHARE if think else 1.0)
        failures = 0
        throttled = 0
        while True:
            with self._sem:
                if not self._acquire(est):
                    return None
                self.requests += 1
                status, body, headers = self._http(prompt, max_tokens, think)
            if status == -1:
                return None
            if status == 200:
                text, used = self._parse_body(body)
                with self._lock:
                    self.usage_tokens += used
                log(f"mellum req think={int(think)} max_tokens={max_tokens} prompt_chars={len(prompt)} "
                    f"used={used} {self._body_stats(body)} empty={int(not text)}", "debug")
                try:
                    self._update_limits(headers, est, used)
                    self._cache_put(prompt, text, think)
                except Exception as exc:  # noqa: BLE001  bookkeeping must never cost a received answer
                    log(f"mellum bookkeeping failed: {type(exc).__name__}", "warn")
                return text
            if status == 429 or status >= 500:
                # refused or failed before generating: nothing was spent, so the estimate goes back into the
                # bucket (it stayed charged before, and a Retry-After of 1 s became 20 s of waiting for tokens)
                with self._lock:
                    self._tk.level = min(self._tk.cap, self._tk.level + min(est, self._tk.cap))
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
            if not think and status in (400, 422):
                self.nothink_ok = False             # the caller falls back to a normal thinking request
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
        prompt = _PROFILE_PROMPT + policy_text[:PROFILE_CHARS]
        text = client.complete(prompt, 600, think=False) if client.nothink_ok else None
        if text is None and not client.nothink_ok:           # switch rejected by the server: one thinking request
            text = client.complete(prompt, 2500)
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

_HEAD = """Classify each numbered value from a source repository as SECRET or SAFE.
SECRET: real password, key or token (also in tests, examples and docs), internal host, company-owned or concrete private IP, personal data of a real person.
SAFE: hash or checksum, ID/UUID, version, date, placeholder or template, public example value, public service host, generic network range, role mailbox, fictional or test person, identifier, path, plain text.
"""

_TAIL = 'Answer with one line per number, "<n>: SECRET" or "<n>: SAFE", nothing else.'

_COMMENT_START = ("#", "//", "--", "/*", "*", "<!--", ";", "%", "rem ", "REM ")


def _short(v: str, width: int = VALUE_WIDTH) -> str:
    return v if len(v) <= width else v[:width] + "..."


def _profile_block(profile: RepoProfile | None) -> str:
    """One 'Repo facts:' line, or '' when the profile is empty."""
    if profile is None:
        return ""
    parts = []
    spec = (("internal zones", profile.internal_zones | profile.internal_hosts),
            ("public exceptions", profile.public_exceptions | profile.external_hosts),
            ("company networks", profile.own_cidrs | profile.own_ips),
            ("external IPs", profile.external_ips),
            ("company domains", profile.org_domains),
            ("fictional people", profile.fictional_people))
    for label, vals in spec:
        out, used = [], 0
        for v in sorted(vals):
            if used + len(v) > 200 or len(out) >= 10:
                break
            out.append(v)
            used += len(v) + 2
        if out:
            parts.append(f"{label}: {', '.join(out)}")
    return ("Repo facts: " + "; ".join(parts) + ".\n") if parts else ""


class _Item:
    __slots__ = ("cluster", "reps", "file")

    def __init__(self, cluster: Cluster, reps: list[Candidate]):
        self.cluster = cluster
        self.reps = reps
        self.file = reps[0].file


def _mark(c: Candidate) -> str:
    """The candidate's own line with the value between « », cut to LINE_WIDTH around it."""
    v = c.value
    shown = v if len(v) <= VALUE_WIDTH else v[:VALUE_WIDTH - 24] + "..." + v[-20:]
    line = c.line_text or ""
    i = line.find(v)
    if i < 0:
        return f"«{shown}»"
    room = max(0, LINE_WIDTH - len(shown))
    left = line[max(0, i - (2 * room) // 3):i]
    right = line[i + len(v):i + len(v) + room - len(left)]
    return (left.lstrip() + "«" + shown + "»" + right.rstrip()).strip()


def _comment_above(fi: FileInfo | None, line: int) -> str:
    """The line directly above when it is a comment: often the only place that says whose host or key this is."""
    if fi is None or line < 2 or line - 1 > len(fi.line_starts):
        return ""
    t = fi.line_text(line - 1).strip()
    if 3 <= len(t) <= 160 and t.startswith(_COMMENT_START):
        return t
    return ""


class _Prompt:
    """Built prompt plus what the answer parser needs to validate '+' lines."""

    def __init__(self):
        self.text = ""
        self.items: list[_Item] = []                                  # index n-1
        self.windows: list[tuple[str, list[tuple[int, int]]]] = []    # (file, ranges)


CTX_RADIUS = 5      # lines shown before and after a value in the first verdict (env GATEWAY_CTX); see VOTE_RADII
CTX_WIDTH = 160


def _ctx_radius() -> int:
    try:
        return max(0, min(12, int(env("GATEWAY_CTX") or CTX_RADIUS)))
    except ValueError:
        return CTX_RADIUS


def _build_prompt(items: list[_Item], files: dict[str, FileInfo], profile: RepoProfile | None,
                  radius: int | None = None) -> _Prompt:
    """radius None = the configured context; 0 = the value's line alone (plus a comment directly above it)."""
    if radius is None:
        radius = _ctx_radius()
    p = _Prompt()
    p.items = items
    out = [_HEAD + _profile_block(profile)]
    last = None
    for n, it in enumerate(items, 1):
        first = it.reps[0]
        if it.file != last:
            out.append(f"FILE {it.file}")
            last = it.file
        fi = files.get(first.file)
        s = f"[{n}] {_mark(first)}"
        if first.decoded and first.decoded != first.value:
            s += f"   (decodes to: {_short(first.decoded, 80)})"
        if radius and fi is not None and 1 <= first.line <= len(fi.line_starts):
            lo, hi = max(1, first.line - radius), min(len(fi.line_starts), first.line + radius)
            for ln in range(lo, hi + 1):
                if ln == first.line:
                    out.append(s)
                else:
                    t = fi.line_text(ln).strip()
                    if t:
                        out.append(f"      {t[:CTX_WIDTH]}")
        else:
            note = _comment_above(fi, first.line)
            if note:
                out.append(f"    {_short(note, 160)}")
            more = [c.value for c in it.reps[1:] if c.value != first.value]
            if more:
                s += "   (same pattern: " + ", ".join(f"«{_short(v, 48)}»" for v in more) + ")"
            out.append(s)
        p.windows.append((first.file, [(first.line, first.line)]))
    out.append(_TAIL)
    p.text = "\n".join(out)
    return p


# --------------------------------------------------------------------------------------------- answer parser

_VERDICT = re.compile(r"^\s*[\[(]?(\d+)[\])]?\s*[:\-.)]\s*\**\s*(SECRET|SAFE)\b", re.I)
_VERDICT_WORD = re.compile(r"\b(SECRET|SAFE)\b")     # upper case only: "not a secret" is prose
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
                got = seen.setdefault(k, set())
                got.add(m.group(2).upper())
                # "1: SAFE or SECRET", "1: SAFE (SECRET if real)": both words on one line are no clear verdict
                got.update(w.upper() for w in _VERDICT_WORD.findall(raw[m.end():]))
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

def _chunks(items: list[_Item], size: int) -> list[list[_Item]]:
    """Balanced chunks of at most ``size`` in priority order; inside a chunk the items of one file stay together."""
    if not items:
        return []
    k = -(-len(items) // size)
    base, extra = divmod(len(items), k)
    out, pos = [], 0
    for j in range(k):
        n = base + (1 if j < extra else 0)
        ch = items[pos:pos + n]
        first_seen = {}
        for i, it in enumerate(ch):
            first_seen.setdefault(it.file, i)
        ch.sort(key=lambda it: first_seen[it.file])      # stable: keeps priority order within a file
        out.append(ch)
        pos += n
    return out


def _make_batches(items: list[_Item], max_requests: int | None = None, mode: str = "auto") -> list[tuple[list[_Item], bool]]:
    """-> [(batch, think)]. Items arrive in priority order. As many as the request budget allows are judged with
    thinking; mode 'auto' sends the overflow without thinking instead of leaving it without a verdict, 'on' never
    does that, 'off' sends everything without thinking. Whatever still does not fit gets no batch (fail closed)."""
    n = len(items)
    if n == 0:
        return []
    if mode == "off":
        plain = _chunks(items, NOTHINK_BATCH)
        return [(b, False) for b in (plain if max_requests is None else plain[:max(0, max_requests)])]
    need = -(-n // BATCH_MAX)
    if max_requests is None or need <= max_requests:
        return [(b, True) for b in _chunks(items, BATCH_MAX)]
    r = max(0, max_requests)
    if mode == "on":
        return [(b, True) for b in _chunks(items[:r * BATCH_MAX], BATCH_MAX)]
    t = r
    while t > 0 and t + -(-(n - t * BATCH_MAX) // NOTHINK_BATCH) > r:
        t -= 1
    head = items[:t * BATCH_MAX]
    tail = items[t * BATCH_MAX:t * BATCH_MAX + (r - t) * NOTHINK_BATCH]
    return [(b, True) for b in _chunks(head, BATCH_MAX)] + [(b, False) for b in _chunks(tail, NOTHINK_BATCH)]


# Answer limit of a thinking request. An answer that is cut off is worth nothing and was paid in full, and only
# generated tokens cost anything, so the limit sits well above the measured need (~700 tokens per hard value;
# 300 per value cut half of the real batches and tripled the bill). It only bounds a thinking loop.
MT_ITEM, MT_BASE = 1100, 2500      # per judged value and per request (env: GATEWAY_MT_ITEM / GATEWAY_MT_BASE)
EXPECTED_SHARE = 0.65              # share of the limit a thinking request is expected to use (rate limiter)


MT_WIDE = 1.6                      # factor for prompts with 5 or more context lines (their thinking is longer)


def _max_tokens(n: int, think: bool = True, radius: int = 0) -> int:
    if not think:
        return 12 * n + 100
    mt = int(env_float("GATEWAY_MT_ITEM", MT_ITEM)) * n + int(env_float("GATEWAY_MT_BASE", MT_BASE))
    return int(mt * MT_WIDE) if radius >= 5 else mt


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
        mode = (env("GATEWAY_THINK") or "auto").lower()
        left = max(0.0, client.deadline.mellum_end - client._clock())
        # two limits: the token rate (REQUESTS_PER_MIN) and what the parallel slots can finish in the time left
        max_requests = max(1, int(min(left / 60.0 * REQUESTS_PER_MIN,
                                      left / THINK_REQUEST_S * client.max_parallel)))
        batches = _make_batches(items, max_requests, mode if mode in ("auto", "on", "off") else "auto")
        asked = sum(len(b) for b, _ in batches)
        # The short requests without thinking go first: queued behind the thinking ones they would be the
        # first to find the time used up. Then the first vote of every item, then the further votes.
        jobs: list[tuple[list[_Item], bool, int | None]] = [(b, t, None if t else 0) for b, t in batches]
        jobs.sort(key=lambda j: j[1])
        voted = _vote_items(items, batches, max_requests - len(batches))
        vote_jobs: list[tuple[list[_Item], bool, int | None]] = []
        for chunk in _chunks(voted, BATCH_MAX):
            vote_jobs += [(chunk, True, r) for r in VOTE_RADII[1:]]
        log(f"mellum judge items={len(items)} batches={len(batches)} thinking={sum(1 for _, t in batches if t)} "
            f"asked={asked} unasked={len(items) - asked} voted={len(voted)}")
        extras_seen: set[tuple[str, int, str]] = set()
        votes: dict[str, list[str]] = {}

        def run(job) -> tuple[dict[str, str], list[tuple[str, int, str]]]:
            return _run_batch(client, job[0], files, profile, think=job[1], radius=job[2])

        def collect(futures) -> None:
            for fut in futures:
                try:
                    verdicts, extras = fut.result()
                except Exception as exc:  # noqa: BLE001
                    log(f"mellum batch failed: {type(exc).__name__}", "warn")
                    continue
                for key, v in verdicts.items():
                    votes.setdefault(key, []).append(v)
                for e in extras:
                    if e not in extras_seen:
                        extras_seen.add(e)
                        res.extras.append(e)

        with ThreadPoolExecutor(max_workers=client.max_parallel) as pool:
            # two rounds: a further vote is cheaper than a first verdict, so side by side in the limiter it would
            # get its tokens first every time and the last first verdicts would never be asked
            collect([pool.submit(run, j) for j in jobs])
            collect([pool.submit(run, j) for j in vote_jobs])
        for key, vs in votes.items():
            v = _combine(vs)
            if v:
                res.verdicts[key] = v
        res.usage_tokens = client.usage_tokens - start_usage
        log(f"mellum judge verdicts={len(res.verdicts)} extras={len(res.extras)} tokens={res.usage_tokens} "
            f"requests={client.requests}")
    except Exception as exc:  # noqa: BLE001
        log(f"judge failed: {type(exc).__name__}", "warn")
    return res


VOTES = 3                  # verdicts per value when the request budget allows (env GATEWAY_VOTES: 1 or 3)
# Context lines of the first, second and third verdict. Measured against the labels on 2 863 tier-H clusters
# (cost = 1.7 x secret weight lost + decoys damaged): the line alone 1396, 3 lines 1398, 5 lines 1232, 8 lines
# 1590 (longer thinking, more answers cut off); the majority of {5 lines, line alone, 3 lines} 1042. No single
# prompt is clearly best, three different views of the same value are: so the first verdict uses the best
# single view and the two further ones the views that disagree with it most usefully.
VOTE_RADII = (5, 0, 3)
LOOP = "LOOP"              # the thinking used up its tokens without an answer


def _vote_items(items: list[_Item], batches: list[tuple[list[_Item], bool]], spare_requests: int) -> list[_Item]:
    """The items that get a second and a third verdict, each from a prompt with more context, in priority order.

    Measured on the tier-H clusters of 45 labelled repos: the majority of three verdicts (3, 5 and 8 lines of
    context) cost a fifth less than the best single one. Two further requests per batch, so only as far as the
    request budget goes; an item either gets all three verdicts or keeps its first."""
    try:
        want = int(env("GATEWAY_VOTES") or VOTES)
    except ValueError:
        want = VOTES
    if want < 3 or spare_requests < 2:
        return []
    thinking = {id(it) for b, t in batches if t for it in b}
    pool = [it for it in items if id(it) in thinking]
    return pool[:(spare_requests // 2) * BATCH_MAX]


def _combine(votes: list[str]) -> str:
    """Majority of three; two verdicts must agree on SAFE; a thinking loop counts as SECRET (fail closed).
    '' = no verdict."""
    if not votes:
        return ""
    secret = sum(1 for v in votes if v != "SAFE")
    if len(votes) >= 3:
        masked = 2 * secret > len(votes)
    elif len(votes) == 2:
        masked = secret > 0
    else:
        masked = votes[0] != "SAFE"
    if not masked:
        return "SAFE"
    # masked either way; only a verdict the model really gave counts as a confirmed secret for propagation
    return "SECRET" if "SECRET" in votes else ""


def _run_batch(client: Client, batch: list[_Item], files: dict[str, FileInfo], profile: RepoProfile,
               depth: int = 0, think: bool = True, radius: int | None = None
               ) -> tuple[dict[str, str], list[tuple[str, int, str]]]:
    """-> ({cluster key: SECRET | SAFE | LOOP}, verified '+' lines)."""
    if not batch:
        return {}, []
    if not think and not client.nothink_ok:
        think = True
    if radius is None:
        radius = _ctx_radius()
    prompt = _build_prompt(batch, files, profile, radius)
    mt = _max_tokens(len(batch), think, radius)
    text = client.complete(prompt.text, mt, think)
    if text is None and not think and not client.nothink_ok:     # the switch was rejected: ask the normal way
        return _run_batch(client, batch, files, profile, depth, True, radius)
    if text == "":
        # The thinking used up a generous max_tokens without an answer: a loop over one item. Asking again with
        # more tokens only burns them (one such batch cost 57k tokens). So: halve the batch once. What still
        # loops gets no verdict and is masked: measured, the values a batch loops over are secrets more often
        # than the rest, and an answer forced without thinking was worse than none.
        if think and len(batch) > 1 and depth < 1:
            half = len(batch) // 2
            v1, e1 = _run_batch(client, batch[:half], files, profile, depth + 1, think, radius)
            v2, e2 = _run_batch(client, batch[half:], files, profile, depth + 1, think, radius)
            v1.update(v2)
            return v1, e1 + e2
        return ({it.cluster.key: LOOP for it in batch} if think else {}), []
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
