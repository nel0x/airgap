"""Final decision (spec 8.8 fail-closed, 8.9 propagation and conflicts) -> MaskSpans.

Order: cluster verdicts -> PII row linkage -> unasked clusters (GATEWAY_UNASKED, default mask) ->
split / PEM groups -> same-value conflicts and propagation -> Mellum '+' extras -> spans.
Only hosts are narrowed to the hostname and URL credentials to the password; everything else is
masked as the candidate span. Never raises: on an internal error every tier S / H candidate is masked.
"""
from __future__ import annotations

import bisect
import re
from collections import defaultdict

from . import features as F
from .model import Candidate, Cluster, FileInfo, MaskSpan, RepoProfile
from .util import env, log

STRONG_SAFE_VALUE = frozenset({"placeholder", "example"})
CRED_GENS = frozenset({"G3", "G4", "G6"})
MAX_PROPAGATION_VALUES = 20000
_WORDCH = re.compile(r"[A-Za-z0-9_]")


def _unasked_verdict(c: Candidate, mode: str) -> tuple[str, str]:
    if mode == "keep":
        return "SAFE", "fail_closed"
    if mode == "rules":                     # experimental: decide the grey zone by points alone
        pts = (c.features or {}).get("points", 3)
        return ("SECRET" if pts >= 3 else "SAFE"), "fail_closed"
    return "SECRET", "fail_closed"


def _specific(v: str) -> bool:
    if len(v) < 6 or "\n" in v or "\r" in v:
        return False
    low = v.lower()
    if low in F.wordlist("common_credentials") or low in F.wordlist("placeholder_words"):
        return False
    if v.isalpha() and F._is_word(low):
        return False
    if v.isdigit() and len(v) < 8:
        return False
    return True


def _strong_specific(v: str) -> bool:
    """Long random value: the same text in another file is the same secret, whatever stands around it."""
    return len(v) >= 12 and _specific(v) and " " not in v and F.is_random(v)


def _cred_context(c: Candidate) -> bool:
    f = c.features or {}
    return (f.get("sem") in ("cred_strong", "cred_weak") or c.kind in ("credential", "url_cred", "token")
            or bool(c.generators & CRED_GENS) or any(r == "prose_signal" for r, _ in c.evidence))


def _confirmed(c: Candidate) -> bool:
    return c.verdict == "SECRET" and c.verdict_source != "fail_closed"


def _set(c: Candidate, verdict: str, source: str) -> None:
    c.verdict = verdict
    c.verdict_source = source
    if c.tier not in ("S", "N", "H"):
        c.tier = "S" if verdict == "SECRET" else "N"


# ----------------------------------------------------------------------------------------------------------
# steps
# ----------------------------------------------------------------------------------------------------------

def _apply_clusters(cands_by_id: dict[int, Candidate], clusters: list[Cluster], verdicts: dict[str, str]) -> None:
    for cl in clusters:
        v = verdicts.get(cl.key)
        if isinstance(v, str):
            v = v.strip().upper()
        if v not in ("SECRET", "SAFE"):
            v = cl.verdict if cl.verdict in ("SECRET", "SAFE") else None
        if v is None:
            continue
        cl.verdict = v
        reps = set(cl.representatives)
        for mid in cl.members:
            c = cands_by_id.get(mid)
            if c is None or c.verdict in ("SECRET", "SAFE") and c.tier != "H":
                continue
            _set(c, v, "mellum" if mid in reps else "cluster")


def _pii_linkage(cands: list[Candidate]) -> None:
    by_line: dict[tuple[str, int], list[Candidate]] = defaultdict(list)
    for c in cands:
        if (c.features or {}).get("ekind", c.kind) in ("person", "email", "phone", "address"):
            by_line[(c.file, c.line)].append(c)
    for members in by_line.values():
        persons = [c for c in members if (c.features or {}).get("ekind", c.kind) == "person"]
        if not persons:
            continue
        fictional = any(p.verdict == "SAFE" and p.features.get("pii_fictional") for p in persons)
        real = any(p.verdict == "SECRET" for p in persons)
        for c in members:
            if c in persons:
                continue
            rule = (c.features or {}).get("rule", "")
            if fictional and not real:
                if c.verdict != "SAFE" or c.tier == "H":
                    _set(c, "SAFE", "propagation")
                    c.features["pii_fictional"] = True
            elif real and (c.tier == "H" and c.verdict == "UNDECIDED"):
                if rule not in ("role_mailbox", "fictional_phone", "example_email", "bot_mailbox"):
                    _set(c, "SECRET", "propagation")


def _groups(cands: list[Candidate]) -> None:
    from .rules import is_split_or_pem
    groups: dict[str, list[Candidate]] = defaultdict(list)
    for c in cands:
        if c.group and is_split_or_pem(c):
            groups[c.group].append(c)
    for members in groups.values():
        if len(members) < 2 or not any(m.verdict == "SECRET" for m in members):
            continue
        for m in members:
            if m.verdict != "SECRET" and (m.features or {}).get("rule") not in STRONG_SAFE_VALUE:
                _set(m, "SECRET", "propagation")


def _value_conflicts(cands: list[Candidate]) -> set[str]:
    """Same value, different verdicts. Returns the set of specific secret values for text propagation."""
    by_val: dict[str, list[Candidate]] = defaultdict(list)
    for c in cands:
        by_val[c.value].append(c)
    specific: set[str] = set()
    for v, members in by_val.items():
        if not any(_confirmed(m) for m in members):
            continue                          # fail-closed masks are not confirmations (spec 8.9)
        if any(m.verdict == "SAFE" and (m.features or {}).get("rule") in STRONG_SAFE_VALUE for m in members):
            for m in members:
                if m.verdict == "SECRET" and (m.features or {}).get("rule") not in ("private_key",):
                    _set(m, "SAFE", "propagation")
            continue
        secret_files = {m.file for m in members if _confirmed(m)}
        flip = env("GATEWAY_PROP_FLIP", "file")          # all | strong | cred | file | none: a rule verdict in another file stands
        if _specific(v):
            specific.add(v)
            for m in members:
                if m.verdict != "SECRET" and (flip == "all" or m.file in secret_files
                                              or (flip == "strong" and _strong_specific(v))
                                              or (flip == "cred" and _cred_context(m))):
                    _set(m, "SECRET", "propagation")
        elif flip != "none":
            for m in members:
                if m.verdict != "SECRET" and (m.file in secret_files or (_cred_context(m) and flip != "file")):
                    _set(m, "SECRET", "propagation")
    return specific


def _quote_at(text: str, s: int, e: int) -> str:
    if s > 0 and e < len(text) and text[s - 1] in "\"'`" and text[e] == text[s - 1]:
        return text[s - 1]
    return ""


def _bounded(text: str, s: int, e: int, value: str) -> bool:
    if _WORDCH.match(value[:1]) and s > 0 and _WORDCH.match(text[s - 1]):
        return False
    if _WORDCH.match(value[-1:]) and e < len(text) and _WORDCH.match(text[e]):
        return False
    return True


def _host_bounded(text: str, s: int, e: int) -> bool:
    if s > 0 and (text[s - 1].isalnum() or text[s - 1] in "-."):
        return False
    if e < len(text) and (text[e].isalnum() or text[e] in "-_"):
        return False
    if e + 1 < len(text) and text[e] == "." and text[e + 1].isalnum():
        return False
    return True


def _trie_regex(values: list[str]) -> re.Pattern | None:
    trie: dict = {}
    for v in values:
        node = trie
        for ch in v:
            node = node.setdefault(ch, {})
        node[""] = True

    def emit(node: dict) -> str:
        end = "" in node
        alts = [re.escape(ch) + emit(sub) for ch, sub in sorted(node.items()) if ch != ""]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return f"(?:{body})?" if end else body

    try:
        return re.compile(emit(trie)) if values else None
    except (re.error, RecursionError):
        return None


CODE_EXT = (".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json", ".toml", ".yaml", ".yml",
            ".java", ".kt", ".go", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".swift",
            ".scala", ".vue", ".svelte", ".lua", ".pl", ".r", ".dart", ".groovy", ".gradle", ".tf", ".hcl")


def _merge(intervals: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    """Union of overlapping candidate spans -> (starts, ends), sorted and disjoint."""
    starts, ends = [], []
    for a, b in sorted(intervals):
        if starts and a < ends[-1]:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)
    return starts, ends


def _inside(merged: tuple[list[int], list[int]], s: int, e: int) -> bool:
    starts, ends = merged
    i = bisect.bisect_right(starts, s) - 1
    return i >= 0 and ends[i] >= e


def _text_occurrences(values: dict[str, Candidate], files: dict[str, FileInfo],
                      spans_by_file: dict[str, list[tuple[int, int]]] | None = None) -> list[MaskSpan]:
    """All exact occurrences of specific secret values in every text file (spec 8.9). In code and parsed
    formats an occurrence counts only inside a known literal / comment / value span, never in code."""
    out: list[MaskSpan] = []
    spans_by_file = spans_by_file or {}
    vals = sorted((v for v in values if len(v) <= 400), key=len, reverse=True)[:MAX_PROPAGATION_VALUES]
    if not vals:
        return out
    pats = []
    for i in range(0, len(vals), 2000):        # chunks keep the trie regex compilable
        p = _trie_regex(vals[i:i + 2000])
        if p is not None:
            pats.append(p)
    for rel, fi in files.items():
        if fi.binary or not fi.text:
            continue
        text = fi.text
        code = rel.lower().endswith(CODE_EXT) or getattr(fi, "fmt", "") in ("code", "json", "yaml", "toml")
        intervals = _merge(spans_by_file.get(rel, [])) if code else ([], [])
        for pat in pats:
            for m in pat.finditer(text):
                v = m.group(0)
                src = values.get(v)
                if src is None:
                    continue
                s, e = m.start(), m.end()
                if code and not _inside(intervals, s, e):
                    continue
                kind = (src.features or {}).get("ekind", src.kind)
                if kind in ("host", "ip", "cidr", "email"):
                    if not _host_bounded(text, s, e):
                        continue
                elif len(v) < 12 and not _bounded(text, s, e, v):
                    continue
                out.append(MaskSpan(file=rel, start=s, end=e, value=v, kind=src.kind, encoding=src.encoding,
                                    decoded=src.decoded, quote=_quote_at(text, s, e), raw=src.raw,
                                    syntax_role=src.syntax_role))
    return out


_SSH_CMD = re.compile(r"(?:^|[\s;&|(`$])(?:ssh|scp|sftp|rsync|mosh|ssh-copy-id)\s[^;&|]*$")
_REMOTE_PATH = re.compile(r":(?!//)[/~.\w]")


def _ssh_remote(fi: FileInfo, s: int, e: int, v: str) -> bool:
    """``login@host:path`` or the target of an ssh-like command: the address part is a host."""
    at = v.rfind("@")
    if at <= 0 or not F.RE_HOSTNAME.match(v[at + 1:]) or not re.fullmatch(r"[A-Za-z0-9._-]+", v[:at]):
        return False
    if _REMOTE_PATH.match(fi.text, e):
        return True
    ls = fi.text.rfind("\n", 0, s) + 1
    return bool(_SSH_CMD.search(fi.text[max(ls, s - 200):s]))


def _public_host(h: str) -> bool:
    """A host of a public SaaS / code hosting / cloud provider: the same list rules.host_verdict keeps."""
    h = h.lower().rstrip(".")
    pub = F.wordlist("public_domains")
    return h in pub or F.registrable(h) in pub


def _spans_for(c: Candidate, files: dict[str, FileInfo], confirmed: bool | None = None) -> list[MaskSpan]:
    """MaskSpans of one SECRET candidate. ``confirmed`` (default: the candidate has a real verdict, not a
    fail-closed one) limits where audit A6 may repeat an uncertain mask."""
    if confirmed is None:
        confirmed = _confirmed(c)
    fi = files.get(c.file)
    s, e, v = c.start, c.end, c.value
    if fi is not None and fi.text[s:e] != v:
        lt0 = fi.line_starts[c.line - 1] if fi.line_starts and 1 <= c.line <= len(fi.line_starts) else 0
        i = fi.text.find(v, lt0, lt0 + len(c.line_text or "") + len(v) + 1) if v else -1
        if i < 0:
            log(f"span mismatch cand={c.id} file={c.file}", "warn")
            return []
        s, e = i, i + len(v)
    f = c.features or {}
    narrow = f.get("narrow")
    kind = f.get("ekind", c.kind)
    if not narrow and kind == "host" and not F.RE_HOSTNAME.match(v):
        m = F.RE_HOST_IN.search(v)
        if m:
            narrow = [(m.start(), m.end(), "host")]
    if not narrow and kind == "email" and fi is not None and _ssh_remote(fi, s, e, v):
        narrow = [(v.rindex("@") + 1, len(v), "host")]      # login@host:path names a host, not a mailbox
        if c.features is not None:
            c.features["narrow"] = narrow                   # keeps the full text out of value propagation
        if _public_host(v[narrow[0][0]:]):
            return []       # git@<public code host>:org/repo names nobody's own infrastructure (rules: public_domain)
    if not narrow and kind in ("ip", "cidr"):
        m = re.match(r"\[?([0-9a-fA-F:.]+(?:/\d{1,3})?)", v)
        if m and m.group(1) != v:
            narrow = [(m.start(1), m.end(1), "ip")]
    if not narrow and kind == "url_cred" and "://" in v:
        m = re.match(r"[A-Za-z][\w+.-]*://[^/?#\s:@]*:([^\s]*)@", v)
        if m:
            narrow = [(m.start(1), m.end(1), "url_cred")]
    spans = []
    if narrow:
        for rs, re_, k in narrow:
            if 0 <= rs < re_ <= len(v):
                spans.append(MaskSpan(file=c.file, start=s + rs, end=s + re_, value=v[rs:re_],
                                      kind=k if k in ("host", "ip", "url_cred") else c.kind, encoding="",
                                      decoded="", quote=c.quote, raw=c.raw, syntax_role="url_part",
                                      confirmed=confirmed))
        return spans
    kind_out = kind if kind in ("credential", "token", "private_key", "url_cred", "ip", "cidr", "host", "email",
                                "phone", "iban", "address", "person", "generic") else c.kind
    return [MaskSpan(file=c.file, start=s, end=e, value=v, kind=kind_out, encoding=c.encoding,
                     decoded=c.decoded, quote=c.quote, raw=c.raw, syntax_role=c.syntax_role,
                     confirmed=confirmed)]


def _extras(extras, files: dict[str, FileInfo], profile: RepoProfile, taken: set) -> list[tuple[Candidate, list]]:
    from . import rules
    out = []
    for item in extras or []:
        try:
            rel, line, value = item
            fi = files.get(rel)
            if fi is None or fi.binary or not isinstance(value, str):
                continue
            value = value.strip().strip("`'\"")
            if len(value) < 4 or "\n" in value or "\r" in value or not fi.line_starts:
                continue
            line = int(line)
            if not 1 <= line <= len(fi.line_starts):
                continue
            ls, le = fi.line_span(line)
            lt = fi.text[ls:le]
            positions = []
            i = lt.find(value)
            while i >= 0:
                s, e = ls + i, ls + i + len(value)
                after = lt[i + len(value):i + len(value) + 3].lstrip()
                if _bounded(fi.text, s, e, value) and not re.match(r"[\"']?\s*(?:=|:(?!//)|=>)", after):
                    positions.append((s, e))
                i = lt.find(value, i + 1)
            if not positions:
                continue
            s, e = positions[0]
            probe = Candidate(file=rel, start=s, end=e, value=value, kind="generic", generators={"G13"},
                              syntax_role="string_literal" if _quote_at(fi.text, s, e) else "prose",
                              line=line, col=s - ls + 1, line_text=lt, quote=_quote_at(fi.text, s, e))
            if rules.hard_safe(probe, fi, profile):
                continue
            if probe.features.get("shape") in ("number", "version", "date") or len(probe.value.split()) >= 4:
                continue
            probe.verdict, probe.verdict_source, probe.tier = "SECRET", "mellum", "S"
            out.append((probe, positions))
        except Exception:  # noqa: BLE001
            continue
    return out


# ----------------------------------------------------------------------------------------------------------
# public API
# ----------------------------------------------------------------------------------------------------------

def emergency_spans(cands: list[Candidate], files: dict[str, FileInfo]) -> list[MaskSpan]:
    """Fail-closed spans without the decision steps: every tier S / H (or unclassified / SECRET) candidate.
    Only rule-decided (tier S) candidates count as confirmed. Never raises."""
    out = []
    for c in cands or []:
        try:
            if c.tier in ("S", "H") or c.verdict == "SECRET" or not c.tier:
                out += _spans_for(c, files, confirmed=c.tier == "S" or _confirmed(c))
        except Exception:  # noqa: BLE001
            continue
    return out


def finalize(cands: list[Candidate], clusters: list[Cluster], verdicts: dict[str, str],
             extras: list[tuple[str, int, str]], files: dict[str, FileInfo], profile: RepoProfile,
             status: dict | None = None) -> list[MaskSpan]:
    """``status`` (optional) gets ``degraded=True`` when the emergency path had to be used."""
    try:
        return _finalize(cands, clusters or [], verdicts or {}, extras or [], files, profile)
    except Exception as exc:  # noqa: BLE001
        log(f"finalize failed ({type(exc).__name__}); masking every tier S/H candidate", "warn")
        if status is not None:
            status["degraded"] = True
        return emergency_spans(cands, files)


def _finalize(cands, clusters, verdicts, extras, files, profile) -> list[MaskSpan]:
    mode = env("GATEWAY_UNASKED", "mask").strip().lower() or "mask"
    by_id = {c.id: c for c in cands}
    _apply_clusters(by_id, clusters, verdicts)
    if env("GATEWAY_PROP_PII", "on") != "off":
        _pii_linkage(cands)
    unasked = 0
    for c in cands:
        if c.verdict in ("SECRET", "SAFE"):
            if c.verdict == "SECRET" and not c.verdict_source:
                c.verdict_source = "rule"
            continue
        if c.tier == "N":
            _set(c, "SAFE", "rule")
        elif c.tier == "S":
            _set(c, "SECRET", "rule")
        else:                               # tier H without verdict, or never classified
            v, src = _unasked_verdict(c, mode)
            _set(c, v, src)
            unasked += 1
    if env("GATEWAY_PROP_GROUPS", "on") != "off":
        _groups(cands)
    specific = _value_conflicts(cands)

    spans: list[MaskSpan] = []
    for c in cands:
        if c.verdict == "SECRET":
            spans += _spans_for(c, files)
    taken = {(s.file, s.start, s.end) for s in spans}

    extra_spans = 0
    prop_src: dict[str, Candidate] = {}
    for c in cands:
        if _confirmed(c) and c.value in specific and c.value not in prop_src and not (c.features or {}).get(
                "narrow"):
            prop_src[c.value] = c
        dec = c.decoded if c.encoding else ""
        if _confirmed(c) and dec and len(dec) >= 8 and _specific(dec) \
                and dec not in prop_src and "\n" not in dec:
            prop_src[dec] = Candidate(file=c.file, start=0, end=0, value=dec, kind=c.kind,
                                      syntax_role=c.syntax_role, features={"ekind": c.kind})
    for probe, positions in _extras(extras, files, profile, taken):
        fi = files[probe.file]
        for s, e in positions:
            if (probe.file, s, e) not in taken:
                spans.append(MaskSpan(file=probe.file, start=s, end=e, value=probe.value, kind="generic",
                                      quote=_quote_at(fi.text, s, e), syntax_role=probe.syntax_role))
                taken.add((probe.file, s, e))
                extra_spans += 1
        if _specific(probe.value) and probe.value not in prop_src:
            prop_src[probe.value] = probe
    intervals: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for c in cands:
        intervals[c.file].append((c.start, c.end))
    prop = 0
    text_mode = env("GATEWAY_PROP_TEXT", "strong")       # all | strong | file | none: other files only for long random values
    files_of: dict[str, set] = defaultdict(set)
    for c in cands:
        if _confirmed(c):
            files_of[c.value].add(c.file)
            if c.encoding and c.decoded:
                files_of[c.decoded].add(c.file)
    safe_at = {(c.file, c.start, c.end) for c in cands if c.verdict == "SAFE"}
    for sp in ([] if text_mode == "none" else _text_occurrences(prop_src, files, intervals)):
        key = (sp.file, sp.start, sp.end)
        if key in taken:
            continue
        if sp.file not in files_of.get(sp.value, ()):
            if not (text_mode == "all" or (text_mode == "strong" and _strong_specific(sp.value))):
                continue
            if text_mode != "all" and key in safe_at:
                continue                      # a rule looked at exactly this occurrence and kept it
        taken.add(key)
        spans.append(sp)
        prop += 1
    # exact duplicates out; overlaps are merged by spans.normalize
    seen, out = set(), []
    for sp in spans:
        k = (sp.file, sp.start, sp.end)
        if k in seen or sp.start >= sp.end or "\n" in sp.value or "\r" in sp.value:
            continue
        seen.add(k)
        out.append(sp)
    n_secret = sum(1 for c in cands if c.verdict == "SECRET")
    log(f"decide: secret={n_secret} unasked={unasked} ({mode}) extras={extra_spans} propagated={prop} "
        f"spans={len(out)}")
    return out
