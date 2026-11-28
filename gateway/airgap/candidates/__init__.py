"""Phase 1: candidate generation (spec section 7).

``generate(fi, tokens)`` runs the generator modules for one file, each guarded by an exception handler and
a per-file time budget, then deduplicates identical spans and fills the record fields of section 5.2.

Sub-modules (each optional: a missing or failing module contributes nothing):
  cred     G1-G6, G9, G12   ``generate(fi, tokens, budget=None, index=None)`` and ``scan_plain(text)``
  encoded  G7, G8           ``generate(fi, tokens, budget=None, index=None)``
  net      G10              ``generate(fi, tokens)`` and ``scan_plain(text)``
  pii      G11              ``generate(fi, tokens)`` and ``scan_plain(text)``

For ``fi.restricted`` (whole file over 5 MB) only cred runs, and cred itself limits to G2, windowed G5 and G12.
The same reduced treatment applies to each line longer than 20000 chars of an otherwise normal file.

Shared helpers used by cred / encoded live here (no top-level import of a sub-module, so importing a
sub-module directly works too).
"""
from __future__ import annotations

import bisect
import importlib
import inspect
import re
import time

from .. import filetypes
from ..model import Candidate, FileInfo, Token
from ..util import entropy, env_float, log

# Most specific kind wins when identical spans are merged.
KIND_RANK = {"private_key": 13, "url_cred": 12, "token": 11, "iban": 10, "email": 9, "cidr": 8, "ip": 7,
             "host": 6, "credential": 5, "phone": 4, "address": 3, "person": 2, "generic": 0}
# Role kept when identical spans disagree: generator-specific roles first, then the lexer roles.
ROLE_RANK = {"url_part": 7, "cli_arg": 6, "string_literal": 5, "config_value": 4, "comment": 3, "prose": 2,
             "identifier": 1, "": 0}
_LEXER_ROLES = ("string_literal", "comment", "prose", "config_value")
_SUBMODULES = ("cred", "encoded", "net", "pii")
_LONG_LINE = 4000          # line_text above this is cut to a window around the span
_LINE_WINDOW = 1000


# ---------------------------------------------------------------------------------------------- watchdog

class Watch:
    """Cooperative time budget. ``ok()`` is cheap; it reads the clock every 32nd call."""
    __slots__ = ("end", "expired", "_n")

    def __init__(self, seconds: float | None = None):
        self.end = time.monotonic() + (seconds if seconds is not None else env_float("GATEWAY_GEN_S", 4.0))
        self.expired = False
        self._n = 0

    def ok(self) -> bool:
        if self.expired:
            return False
        self._n += 1
        if not self._n & 31 and time.monotonic() > self.end:
            self.expired = True
        return not self.expired


# ---------------------------------------------------------------------------------------------- token index

class TokIndex:
    """Sorted lexer tokens with containment lookups. Tokens may be nested (a JSON text inside a config scalar:
    the whole scalar is one token and each leaf of it another); lookups return the innermost token."""

    def __init__(self, tokens: list[Token]):
        self.toks = sorted((t for t in tokens if t.end > t.start), key=lambda t: (t.start, -t.end))
        self.starts = [t.start for t in self.toks]
        self.parent: list[int] = []
        self.nested = False
        stack: list[int] = []
        for i, t in enumerate(self.toks):
            while stack and self.toks[stack[-1]].end <= t.start:
                stack.pop()
            if stack and self.toks[stack[-1]].end >= t.end:
                self.parent.append(stack[-1])
                self.nested = True
            else:
                self.parent.append(-1)
            stack.append(i)

    def containing(self, s: int, e: int) -> Token | None:
        i = bisect.bisect_right(self.starts, s) - 1
        if not self.nested:
            for j in (i, i - 1):
                if 0 <= j < len(self.toks):
                    t = self.toks[j]
                    if t.start <= s and e <= t.end:
                        return t
            return None
        j = i
        while j >= 0:
            t = self.toks[j]
            if t.start <= s and e <= t.end:
                return t
            j = self.parent[j]
        return None

    def ancestors(self, tok: Token) -> list[Token]:
        """Tokens that contain ``tok`` (outermost last); empty for a flat token index."""
        if not self.nested:
            return []
        i = bisect.bisect_left(self.starts, tok.start)
        while i < len(self.toks) and self.toks[i] is not tok:
            i += 1
        out = []
        j = self.parent[i] if i < len(self.toks) else -1
        while j >= 0:
            out.append(self.toks[j])
            j = self.parent[j]
        return out

    def at(self, pos: int) -> Token | None:
        return self.containing(pos, pos + 1)

    def first_start_in(self, s: int, e: int) -> Token | None:
        i = bisect.bisect_right(self.starts, s)
        if i < len(self.toks) and self.toks[i].start < e:
            return self.toks[i]
        return None

    def fit(self, s: int, e: int) -> tuple[int, int, Token | None] | None:
        """Clip a span so that it lies inside one token (or entirely outside all tokens)."""
        t = self.containing(s, e)
        if t is not None:
            return s, e, t
        ts = self.at(s)
        if ts is not None:                       # starts inside a token, ends outside: clip to it
            return (s, ts.end, ts) if ts.end > s else None
        te = self.first_start_in(s, e)
        if te is None:
            return s, e, None
        if te.start - s >= 4:                    # starts outside, runs into a token: keep the outside part
            return s, te.start, None
        ne = min(e, te.end)
        return (te.start, ne, te) if ne > te.start else None

    def gaps(self, lo: int, hi: int):
        """(start, end) ranges of [lo, hi) not covered by any token."""
        pos = lo
        i = bisect.bisect_left(self.starts, lo)
        if i > 0 and self.toks[i - 1].end > lo:
            pos = self.toks[i - 1].end
        while i < len(self.toks) and self.toks[i].start < hi:
            t = self.toks[i]
            if t.start > pos:
                yield pos, t.start
            pos = max(pos, t.end)
            i += 1
        if pos < hi:
            yield pos, hi


# ---------------------------------------------------------------------------------------------- shared predicates

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NONWORD = re.compile(r"[^0-9a-z]+")
_SPLIT_PATH = re.compile(r"->|::|[.\[\]/]")


def normalize_identifier(ident: str) -> str:
    """Last component of an identifier / key, snake_case lower: ``this.apiKey`` -> ``api_key``."""
    if not ident:
        return ""
    s = ident.strip().strip("\"'`$@:")
    parts = [p for p in _SPLIT_PATH.split(s) if p.strip("\"'` $@:")]
    if parts:
        s = parts[-1].strip("\"'` $@:")
    s = _CAMEL.sub("_", s).lower()
    return _NONWORD.sub("_", s).strip("_")


def char_kinds(s: str) -> int:
    lo = up = dg = ot = False
    for c in s:
        if c.islower():
            lo = True
        elif c.isupper():
            up = True
        elif c.isdigit():
            dg = True
        else:
            ot = True
    return lo + up + dg + ot


_G5_CHARS = re.compile(r"[A-Za-z0-9+/=_\-.~]+")
_HEXCHARS = frozenset("0123456789abcdefABCDEF")
_IDENT_CHAIN = re.compile(r"[A-Za-z_$][A-Za-z_$0-9]*(?:\.[A-Za-z_$][A-Za-z_$0-9]*)*")
_LOG2 = {}


def _thresh(n: int, hexa: bool) -> float:
    key = (min(n, 64), hexa)
    v = _LOG2.get(key)
    if v is None:
        import math
        v = 0.8 * math.log2(min(n, 64))
        v = min(v, 3.0 if hexa else 4.0)
        _LOG2[key] = v
    return v


_VOWELS = frozenset("aeiouAEIOU")
_WORDY = re.compile(r"[A-Za-z][a-z]*+(?:[-_./][A-Za-z][a-z]*+)*+")   # Demo-Login, Spring_Sale


def unpronounceable(s: str) -> bool:
    """Alphabetic string >= 6 that no natural word looks like: a run of 5+ consonants or almost no vowels."""
    if len(s) < 6 or not s.isascii() or not s.isalpha():
        return False
    run = best = vowels = 0
    for c in s:
        if c in _VOWELS:
            vowels += 1
            run = 0
        else:
            run += 1
            if run > best:
                best = run
    return best >= 5 or (len(s) >= 8 and vowels <= len(s) * 0.15)


def looks_random(s: str, quoted: bool = False) -> bool:
    """G5 shape test (spec 7.1): token >= 12 from [A-Za-z0-9+/=_-.~] above an alphabet-specific entropy
    threshold; quoted tokens >= 8 with at least three character classes; quoted alphabetic strings that
    are unpronounceable (random lower-case passwords carry no digits)."""
    n = len(s)
    if quoted and unpronounceable(s):
        return True
    if n < 8 or n > 4096:
        return False
    if quoted and " " not in s and char_kinds(s) >= 3 and not _WORDY.fullmatch(s):
        return True
    if n < 12 or not _G5_CHARS.fullmatch(s):
        return False
    hexa = all(c in _HEXCHARS for c in s)
    return entropy(s) >= _thresh(n, hexa)


def looks_random_raw(s: str, code: bool) -> bool:
    """Stricter G5 for text outside every token: letters and digits mixed, never a code identifier."""
    if not any(c.isdigit() for c in s) or not any(c.isalpha() for c in s):
        return False
    if code and _IDENT_CHAIN.fullmatch(s):
        return False
    return looks_random(s)


# ---------------------------------------------------------------------------------------------- fallback lexer

_FB_STR = re.compile(r""""(?:[^"\\\r\n]|\\.)*+"|'(?:[^'\\\r\n]|\\.)*+'|`(?:[^`\\\r\n]|\\.)*+`""")
_FB_ASSIGN_BEFORE = re.compile(r"""(?<![\w$.\-@])([A-Za-z_$@][\w$.\-]*+)["'\]]?[ \t]*(?::=|=>|=|:)[ \t]*[rbufRBUF@$]?$""")
_FB_KV = re.compile(r"""^[ \t]*(?:export[ \t]+|ENV[ \t]+|ARG[ \t]+|set[ \t]+)?([\w.\-]+)[ \t]*[=:][ \t]*(.*?)[ \t]*$""")
_FB_COMMENT = re.compile(r"^[ \t]*(#|//|;|--|\*|/\*)[ \t]?")
_FB_KV_FMTS = ("env", "ini", "properties", "conf", "shell", "dockerfile", "toml", "yaml", "hcl")
_FB_PROSE_FMTS = ("markdown", "text", "log", "csv")


def fallback_tokens(fi: FileInfo) -> list[Token]:
    """Tiny line lexer, used only when the real lexer produced nothing for a non-restricted file."""
    out: list[Token] = []
    text = fi.text
    starts = fi.line_starts or [0]
    for ln in range(1, len(starts) + 1):
        s, e = fi.line_span(ln) if fi.line_starts else (0, len(text))
        if e <= s:
            continue
        line = text[s:e]
        cm = _FB_COMMENT.match(line)
        if cm and fi.fmt not in _FB_PROSE_FMTS:
            cs = s + cm.end()
            if e > cs:
                out.append(Token(cs, e, "comment"))
            continue
        if fi.fmt in _FB_PROSE_FMTS:
            ls = len(line) - len(line.lstrip())
            if s + ls < e:
                out.append(Token(s + ls, e, "prose"))
            continue
        if fi.fmt in _FB_KV_FMTS:
            m = _FB_KV.match(line)
            if m and m.group(2):
                vs, ve = s + m.start(2), s + m.end(2)
                q = ""
                if ve - vs >= 2 and text[vs] in "\"'" and text[ve - 1] == text[vs]:
                    q = text[vs]
                    vs, ve = vs + 1, ve - 1
                if ve > vs:
                    out.append(Token(vs, ve, "config_value", identifier=m.group(1), quote=q))
                continue
        for m in _FB_STR.finditer(line):
            if m.end() - m.start() <= 2:
                continue
            b = _FB_ASSIGN_BEFORE.search(line, 0, m.start())
            out.append(Token(s + m.start() + 1, s + m.end() - 1, "string_literal",
                             identifier=b.group(1) if b else "", quote=m.group(0)[0]))
    return out


# ---------------------------------------------------------------------------------------------- driver

_MODS: dict[str, object] = {}
_SIGS: dict[str, set] = {}


def _load(name: str):
    if name not in _MODS:
        try:
            _MODS[name] = importlib.import_module(f"{__name__}.{name}")
        except Exception as exc:  # noqa: BLE001 - a missing module contributes nothing
            log(f"candidates.{name} unavailable: {type(exc).__name__}", "debug")
            _MODS[name] = None
    return _MODS[name]


def _params(name: str, fn) -> set:
    if name not in _SIGS:
        try:
            _SIGS[name] = set(inspect.signature(fn).parameters)
        except (TypeError, ValueError):
            _SIGS[name] = set()
    return _SIGS[name]


def _run(name: str, mod, fi: FileInfo, tokens: list[Token], idx: TokIndex, budget: float) -> list:
    fn = getattr(mod, "generate", None)
    if fn is None:
        return []
    kw = {}
    ps = _params(name, fn)
    if "budget" in ps:
        kw["budget"] = budget
    if "index" in ps:
        kw["index"] = idx
    return fn(fi, tokens, **kw) or []


def _in_spans(spans: list[tuple[int, int]], starts: list[int], s: int, e: int) -> bool:
    """True when [s, e) overlaps one of the sorted, disjoint ``spans``."""
    i = bisect.bisect_right(starts, s) - 1
    if i >= 0 and spans[i][1] > s:
        return True
    return i + 1 < len(spans) and spans[i + 1][0] < e


def _coerce(items, fi: FileInfo, name: str) -> list[Candidate]:
    gen = {"net": "G10", "pii": "G11"}.get(name, "G5")
    out = []
    for it in items:
        if isinstance(it, Candidate):
            out.append(it)
        elif isinstance(it, tuple) and len(it) >= 3:
            s, e, kind = it[0], it[1], it[2]
            out.append(Candidate(fi.rel, s, e, "", kind, {it[3] if len(it) > 3 else gen}, ""))
    return out


def _run_modules(fi: FileInfo, toks: list[Token], idx: TokIndex, budget: float, raw: list[Candidate],
                 only: str | None = None) -> None:
    for name in _SUBMODULES:
        if only is not None and name != only:
            continue
        if fi.restricted and name != "cred":
            continue
        mod = _load(name)
        if mod is None:
            continue
        t0 = time.monotonic()
        try:
            raw.extend(_coerce(_run(name, mod, fi, toks, idx, budget), fi, name))
        except Exception as exc:  # noqa: BLE001 - never let a value reach a traceback
            log(f"candidates.{name} failed on {fi.rel}: {type(exc).__name__}", "warn")
        dt = time.monotonic() - t0
        if dt > budget:
            log(f"candidates.{name} slow on {fi.rel}: {dt:.1f}s", "warn")


def generate(fi: FileInfo, tokens: list[Token]) -> list[Candidate]:
    """All candidates of one file: deduplicated by span, fields of spec 5.2 filled, sorted by span.

    Lines longer than ``filetypes.RESTRICT_LINE`` get the reduced treatment only (cred: G2, windowed G5, G12);
    every other line is scanned by every generator on an offset-preserving view with those lines blanked."""
    if fi.binary or not fi.text:
        return []
    n = len(fi.text)
    toks = [t for t in (tokens or []) if 0 <= t.start < t.end <= n]
    longs: list[tuple[int, int]] = []
    if not fi.restricted:
        try:
            longs = filetypes.long_line_spans(fi)
        except Exception as exc:  # noqa: BLE001
            log(f"long lines {fi.rel}: {type(exc).__name__}", "warn")
    view = fi
    if longs:
        try:
            view = filetypes.view_without_long(fi, longs)
            starts = [a for a, _ in longs]
            toks = [t for t in toks if not _in_spans(longs, starts, t.start, t.end)]
        except Exception as exc:  # noqa: BLE001
            log(f"long-line view {fi.rel}: {type(exc).__name__}", "warn")
            view, longs = fi, []
    if not toks and not fi.restricted:
        try:
            toks = fallback_tokens(view)
        except Exception as exc:  # noqa: BLE001
            log(f"fallback lexer {fi.rel}: {type(exc).__name__}", "warn")
            toks = []
    idx = TokIndex(toks)
    budget = env_float("GATEWAY_GEN_S", 4.0)
    raw: list[Candidate] = []
    _run_modules(view, toks, idx, budget, raw)
    if longs:
        try:
            lv = filetypes.view_only_long(fi, longs)
            _run_modules(lv, [], TokIndex([]), budget, raw, only="cred")
        except Exception as exc:  # noqa: BLE001
            log(f"long-line scan {fi.rel}: {type(exc).__name__}", "warn")
    return finalize(fi, raw, idx)


def _better_ident(a: str, b: str) -> str:
    if not a:
        return b
    if not b or a == b:
        return a
    from_cred = _load("cred")
    if from_cred is not None:
        try:
            if from_cred.credential_stem(b) > from_cred.credential_stem(a):
                return b
        except Exception:  # noqa: BLE001
            pass
    return a


def finalize(fi: FileInfo, raw: list[Candidate], idx: TokIndex) -> list[Candidate]:
    """Validate, clip to one line and one token, merge identical spans, fill line/col/context fields."""
    text = fi.text
    n = len(text)
    merged: dict[tuple[int, int], Candidate] = {}
    for c in raw:
        s, e = c.start, c.end
        if not (isinstance(s, int) and isinstance(e, int)) or s < 0 or e > n or e <= s:
            continue
        cut = _first_newline(text, s, e)
        if cut is not None:
            e = cut
            if e <= s:
                continue
        fit = idx.fit(s, e)
        if fit is None:
            continue
        s, e, tok = fit
        if e <= s:
            continue
        key = (s, e)
        if tok is not None and idx.nested and tok.identifier:
            # a generator that scanned the outer token of a nested JSON text reports the outer key: use the leaf's
            if c.identifier and c.identifier.lower() != tok.identifier.lower() and any(
                    a.identifier.lower() == c.identifier.lower() for a in idx.ancestors(tok)):
                c.identifier, c.key_path = tok.identifier, tok.key_path
        role = c.syntax_role if c.syntax_role in ("url_part", "cli_arg") else ""
        if tok is not None:
            role = role or tok.role
        else:
            role = role or (c.syntax_role if c.syntax_role in ("identifier", "config_value", "prose", "comment")
                            else _outside_role(fi, s, e))
        old = merged.get(key)
        if old is None:
            nc = Candidate(fi.rel, s, e, text[s:e], c.kind if c.kind in KIND_RANK else "generic",
                           set(c.generators) or {"G5"}, role)
            nc.identifier = c.identifier or (tok.identifier if tok is not None else "")
            nc.key_path = c.key_path or (tok.key_path if tok is not None else "")
            nc.quote = tok.quote if tok is not None else ""
            nc.raw = tok.raw if tok is not None else False
            nc.decoded, nc.encoding = c.decoded, c.encoding
            nc.group = c.group or (tok.group if tok is not None else "")
            merged[key] = nc
            continue
        old.generators |= set(c.generators)
        if KIND_RANK.get(c.kind, 0) > KIND_RANK.get(old.kind, 0):
            old.kind = c.kind
        if ROLE_RANK.get(role, 0) > ROLE_RANK.get(old.syntax_role, 0):
            old.syntax_role = role
        old.identifier = _better_ident(old.identifier, c.identifier)
        old.key_path = old.key_path or c.key_path
        if "G8" in c.generators and c.decoded:
            old.decoded, old.encoding = c.decoded, c.encoding     # a split part carries the joined value
        elif "G8" in old.generators and old.decoded:
            pass
        elif c.encoding and not old.encoding:
            old.decoded, old.encoding = c.decoded, c.encoding
        elif c.decoded and not old.decoded:
            old.decoded = c.decoded
        if c.group and (not old.group or (tok is not None and old.group == tok.group)):
            old.group = c.group
    out = sorted(merged.values(), key=lambda c: (c.start, c.end))
    line_cache: dict[int, tuple[str, int]] = {}
    for c in out:
        c.identifier = normalize_identifier(c.identifier)
        ln = fi.line_of(c.start) if fi.line_starts else 1
        c.line = ln
        ls = fi.line_starts[ln - 1] if fi.line_starts else 0
        c.col = c.start - ls + 1
        lt = line_cache.get(ln)
        if lt is None:
            lt = (fi.line_text(ln) if fi.line_starts else text, ls)
            line_cache[ln] = lt
        full = lt[0]
        if len(full) > _LONG_LINE:
            a = max(0, c.start - ls - _LINE_WINDOW)
            c.line_text = full[a:c.end - ls + _LINE_WINDOW]
        else:
            c.line_text = full
    return out


def _first_newline(text: str, s: int, e: int) -> int | None:
    a = text.find("\n", s, e)
    b = text.find("\r", s, e)
    if a < 0 and b < 0:
        return None
    return min(x for x in (a, b) if x >= 0)


_ASSIGN_LEFT = re.compile(r"[=:][ \t]*[\"']?$")


def _outside_role(fi: FileInfo, s: int, e: int) -> str:
    ls = text_line_start(fi, s)
    before = fi.text[max(ls, s - 200):s]
    if fi.fmt == "code" and _IDENT_CHAIN.fullmatch(fi.text[s:e]):
        return "identifier"
    if _ASSIGN_LEFT.search(before):
        return "config_value"
    if fi.fmt in ("markdown", "text", "log"):
        return "prose"
    return "config_value"


def text_line_start(fi: FileInfo, pos: int) -> int:
    if not fi.line_starts:
        return fi.text.rfind("\n", 0, pos) + 1
    return fi.line_starts[fi.line_of(pos) - 1]
