"""Format-preserving and typed surrogates (spec 9.2-9.4).

Randomness comes only from the ``secrets`` CSPRNG (``GATEWAY_SEED`` switches to a seeded PRNG for tests). A
surrogate keeps the alphabet of the value and roughly its length, so that it reads like the same kind of
thing; it does not keep the shape: which character is a capital, a digit or a sign, and for passwords where
the punctuation stands and how long exactly the value is (see ``Factory.fps``). Typed values (addresses,
hosts, IBANs, hex keys) keep their format. Invariants kept by ``Factory``:

* one value <-> one surrogate across the repo (``by_value`` / ``by_surr``);
* no surrogate occurs in the original corpus (all files, binary ones too);
* no surrogate is a substring of another one;
* a surrogate shares no scorer window (``max(8, ceil(0.6 n))`` chars, exact match below 8) with its value or
  with another masked value of the same files (checked exactly where a shared window is possible at all).
"""
from __future__ import annotations

import base64
import bisect
import binascii
import math
import random
import re
import secrets
import string
from collections import defaultdict
from functools import lru_cache

from . import data
from .model import FileInfo, MaskSpan
from .restore import Matcher
from .spans import ESC
from .util import env, log

UP, LO, DG = string.ascii_uppercase, string.ascii_lowercase, string.digits
HEX_LO, HEX_UP = "0123456789abcdef", "0123456789ABCDEF"
LABEL = LO + DG
MAX_TRIES = 32
MIN_FPS_LEN = 6        # shorter values get a tag-style surrogate (see _draw)
# free-form credentials also change length and punctuation places: up to VARY_PLAIN_MAX characters always, up to
# VARY_MAX when they contain punctuation (a longer run of letters and digits alone is a key of a fixed length)
VARY_MIN, VARY_PLAIN_MAX, VARY_MAX = 6, 16, 24
# punctuation that may move inside a free-form credential. Not: separators and quotes (/ \ : . = , ; brackets,
# blanks), which carry structure, and $ # @ % & |, which start an interpolation, a comment, a format or a
# shell operator depending on what follows them.
_MOVABLE = frozenset("!?^~+-_*")
_ANCHORED = frozenset("$#@%&|")
CHECK_ALL_BELOW = 10           # surrogates with fewer random chars are always checked one by one
NEIGHBOUR_WORK = 5_000_000     # neighbour comparisons one factory may spend (about 8 s); see Factory._neighbours
NEIGHBOUR_RESERVE_S = 45.0     # with less time left than this, only short neighbours are checked

TAG_TYPES = {"credential": "PW", "token": "TOK", "private_key": "KEY", "url_cred": "URL", "ip": "IP",
             "cidr": "NET", "host": "HOST", "email": "MAIL", "phone": "TEL", "iban": "IBAN",
             "address": "ADDR", "person": "NAME", "generic": "SEC"}
KIND_PRIORITY = ("private_key", "url_cred", "iban", "email", "phone", "cidr", "ip", "host", "person",
                 "address", "token", "credential", "generic")

FALLBACK_FIRST = ("Erika", "Max", "Lena", "Jonas", "Mira", "Tobias", "Greta", "Lukas", "Ida", "Bastian",
                  "Frieda", "Konrad", "Ylva", "Anselm", "Rike", "Oskar", "Thea", "Malte", "Wenke", "Ivo")
FALLBACK_LAST = ("Mustermann", "Probe", "Beispiel", "Platzhalter", "Testfeld", "Musterfrau", "Ersatz",
                 "Fiktiv", "Blindtext", "Nullmann", "Vorlage", "Dummyhof", "Leerstelle", "Strohmann",
                 "Exemplar", "Schablone", "Attrappe", "Kulisse", "Modellmann", "Entwurf")

_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})")
_IPV6 = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
_CIDR4 = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})")
_CIDR6 = re.compile(r"([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)/(\d{1,3})")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})+\.?")
_AT = r"(?:\s*[\[\(\{<]\s*at\s*[\]\)\}>]\s*|\s+at\s+|@)"
_DOT = r"(?:\s*[\[\(\{<]\s*dot\s*[\]\)\}>]\s*|\s+dot\s+|\.)"
_EMAIL = re.compile(rf"(?P<local>[^\s@\[\(\{{<]+?)(?P<at>{_AT})(?P<domain>[A-Za-z0-9-]+(?:{_DOT}[A-Za-z0-9-]+)+)",
                    re.I)
_DOT_RE = re.compile(_DOT, re.I)
_PHONE = re.compile(r"[+(]?[0-9][0-9 ()./-]{4,}[0-9]")
_IBAN = re.compile(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{8,30}")
_NAME_WORD = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)*\.?")
_PREFIX = re.compile(r"(?:AKIA|ASIA|AIza|(?:[A-Za-z]{2,6}[_-]){1,2})")
_NUMERIC = re.compile(r"[+-]?\d")
_SECOND_LEVEL = frozenset(("co", "com", "net", "org", "ac", "gov", "edu", "or", "ne", "go"))
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}")


# --------------------------------------------------------------------------- helpers


def shares_window(form: str, s: str) -> bool:
    """Would ``s`` in a file leak ``form`` by the scorer's definition (background ignored)?"""
    n = len(form)
    if n == 0 or not s:
        return False
    if n < 8:
        return form in s
    w = max(8, math.ceil(0.6 * n))
    if w > len(s):
        return False
    step = 1 if n <= 4096 else max(1, (n - w) // 512)
    return any(form[i:i + w] in s for i in range(0, n - w + 1, step))


@lru_cache(maxsize=4096)
def _script_pool(base: int, lower: bool, upper: bool) -> str:
    out = []
    for cp in range(base, base + 64):
        ch = chr(cp)
        if 0xD800 <= cp <= 0xDFFF or not ch.isalpha():
            continue
        if ch.islower() == lower and ch.isupper() == upper:
            out.append(ch)
    return "".join(out)


class _Info:
    __slots__ = ("kind", "encoding", "decoded", "unquoted", "files")

    def __init__(self, kind="generic", encoding="", decoded="", unquoted=False, files=()):
        self.kind, self.encoding, self.decoded = kind, encoding, decoded
        self.unquoted, self.files = unquoted, set(files)


class _Draw:
    """A candidate surrogate plus what the validator needs to know about it."""
    __slots__ = ("text", "n_random", "fixed_run", "decoded", "typed")

    def __init__(self, text, n_random=0, fixed_run=0, decoded="", typed=False):
        self.text, self.n_random, self.fixed_run, self.decoded, self.typed = text, n_random, fixed_run, decoded, typed


def zone_of(host: str) -> str:
    labels = [x for x in host.lower().rstrip(".").split(".") if x]
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def iban_valid(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if not _IBAN.fullmatch(s):
        return False
    num = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(num) % 97 == 1


# --------------------------------------------------------------------------- factory


class Factory:
    def __init__(self, files: list[FileInfo], seed: str | None = None):
        if seed is None:
            seed = env("GATEWAY_SEED") or None
        self.rng = random.Random(f"airgap:{seed}") if seed else secrets.SystemRandom()
        self.style = env("GATEWAY_PLACEHOLDER", "fps").strip().lower() or "fps"
        self.corpus = "\x00".join(f.text for f in files)
        self.by_value: dict[str, str] = {}
        self.by_surr: dict[str, str] = {}
        self.info: dict[str, _Info] = {}
        self._file_forms: dict[str, set[str]] = {}
        self._nb_cache: dict[tuple, list[str]] = {}
        self._nb_work = NEIGHBOUR_WORK
        self.deadline = None             # set by the audit: draws get cheaper when time runs short
        self._zones: dict[str, str] = {}
        self._tag_n = 0
        self._ip4_i = 0
        self.stats = defaultdict(int)

    # ------------------------------------------------------------------ public API

    def assign(self, spans_by_file: dict[str, list[MaskSpan]]) -> None:
        groups: dict[str, list[MaskSpan]] = defaultdict(list)
        for rel, lst in spans_by_file.items():
            forms = self._file_forms.setdefault(rel, set())
            for sp in lst:
                groups[sp.value].append(sp)
                forms.add(sp.value)
                if sp.decoded:
                    forms.add(sp.decoded)
        self._nb_cache.clear()
        new = []
        for value in sorted(groups):
            self._merge_info(value, groups[value])
            if value in self.by_value:
                continue
            self._register(value, self._draw(value, self.info[value]))
            new.append(value)
        if new:
            self._batch_fix(new)
        for value, lst in groups.items():
            s = self.by_value[value]
            for sp in lst:
                sp.surrogate = s

    def tag(self, value: str, kind: str) -> str:
        """Tag-style surrogate ``AG_<TYPE>_<NNNN>_<salt4>``, registered for ``value``."""
        info = self.info.get(value) or _Info(kind=kind)
        self.info.setdefault(value, info)
        for i in range(MAX_TRIES * 4):
            cand = self._tag_text(kind or info.kind)
            # a value of a few chars (say "0") may be unavoidable inside any tag; the scorer ignores such
            # short strings when they also occur elsewhere in the file, so the window rule is relaxed late
            if self._ok_global(cand, value, strict=i < MAX_TRIES):
                self._register(value, cand)
                return cand
        for _ in range(MAX_TRIES * 4):                      # last resort: only what restore strictly needs
            cand = self._tag_text(kind or info.kind) + "".join(self.rng.choice(LABEL) for _ in range(8))
            if cand not in self.by_surr and cand not in self.corpus \
                    and not any(len(t) >= MIN_FPS_LEN and (cand in t or t in cand) for t in self.by_surr):
                self._register(value, cand)
                return cand
        raise RuntimeError("no free tag surrogate")

    def redraw(self, value: str) -> str:
        """Fresh surrogate for an already registered value (audit repair), fully checked one by one."""
        info = self.info.get(value) or _Info()
        self.info.setdefault(value, info)
        old = self.by_value.get(value)
        for _ in range(MAX_TRIES):
            d = self._draw(value, info)
            if d.text != old and self._ok_global(d.text, value):
                self._register(value, d.text)
                return d.text
        return self.tag(value, info.kind)

    def surrogate(self, value: str) -> str | None:
        return self.by_value.get(value)

    # ------------------------------------------------------------------ registry

    def _merge_info(self, value: str, spans: list[MaskSpan]) -> None:
        info = self.info.get(value)
        if info is None:
            info = self.info[value] = _Info()
        kinds = {sp.kind for sp in spans} | {info.kind}
        for k in KIND_PRIORITY:
            if k in kinds:
                info.kind = k
                break
        for sp in spans:
            if sp.encoding and not info.encoding:
                info.encoding, info.decoded = sp.encoding, sp.decoded
            if not sp.quote and sp.syntax_role not in ("comment", "prose"):
                info.unquoted = True
            info.files.add(sp.file)

    def _register(self, value: str, s) -> None:
        if isinstance(s, _Draw):
            s = s.text
        old = self.by_value.get(value)
        if old is not None and self.by_surr.get(old) == value:
            del self.by_surr[old]
        self.by_value[value] = s
        self.by_surr[s] = value

    def _unregister(self, value: str) -> None:
        old = self.by_value.pop(value, None)
        if old is not None and self.by_surr.get(old) == value:
            del self.by_surr[old]

    # ------------------------------------------------------------------ validation

    def _neighbours(self, info: _Info, value: str, max_len: int) -> list[str]:
        """Other masked forms of the value's files that a surrogate of it has to be checked against.

        The list is cached per (files, length limit) for one ``assign`` call, and the whole factory has a work
        budget: a data file with tens of thousands of values would otherwise cost values x 3000 window scans.
        Past the budget (or late in the run) only the short forms are checked, which the scorer matches exactly."""
        late = self.deadline is not None and self.deadline.left() < NEIGHBOUR_RESERVE_S
        if late or self._nb_work <= 0:
            max_len = min(max_len, 7)
        key = (tuple(sorted(info.files)), max_len)
        got = self._nb_cache.get(key)
        if got is None:
            out = set()
            cap = 3000
            for rel in key[0]:
                for f in self._file_forms.get(rel, ()):
                    if len(f) <= max_len:
                        out.add(f)
                        if len(out) >= cap:
                            break
                if len(out) >= cap:
                    break
            got = self._nb_cache[key] = sorted(out)
        if self._nb_work <= 0:
            return got[:500]
        self._nb_work -= len(got)
        return got

    def _ok_local(self, value: str, info: _Info, d: _Draw) -> bool:
        s = d.text
        if not s or s == value or s in self.by_surr or "\n" in s or "\r" in s:
            return False
        if shares_window(value, s):
            return False
        if info.decoded and shares_window(info.decoded, d.decoded or s):
            return False
        # a shared window with another masked value of the same files is possible only through non-random
        # text; short values (< 8 chars, exact-match rule of the scorer) are always checked
        full = d.typed or d.fixed_run >= 8 or d.n_random < CHECK_ALL_BELOW
        limit = int(len(s) / 0.6) + 2 if full else 7
        for f in self._neighbours(info, value, limit):
            if f == value:
                continue
            if (f in s) if len(f) < 8 else shares_window(f, s):
                return False
        return True

    def _contains_or_contained(self, s: str) -> bool:
        if len(self.by_surr) > 20000:
            return False                                   # left to the batch check / audit A4
        for t in self.by_surr:
            if s in t or t in s:
                return True
        return False

    def _ok_global(self, s: str, value: str, strict: bool = True) -> bool:
        info = self.info.get(value) or _Info()
        if not s or s == value or (s in self.by_surr and self.by_surr[s] != value):
            return False
        if (strict or len(value) >= 8) and shares_window(value, s):
            return False
        if s in self.corpus:
            return False
        if info.decoded and shares_window(info.decoded, s):
            return False
        old = self.by_value.get(value)
        for t in self.by_surr:
            if t != old and (s in t or t in s):
                return False
        return True

    def _batch_fix(self, new: list[str]) -> None:
        """Corpus collisions and substring relations for freshly drawn surrogates, checked in bulk."""
        pending = list(new)
        for _round in range(4):
            if not pending:
                return
            bad = set()
            fresh = {self.by_value[v]: v for v in pending if v in self.by_value}
            # (a) occurrence in the original corpus, one pass for all fresh surrogates
            m = Matcher(fresh)
            for _s, _e, key in m.overlapping(self.corpus):
                bad.add(fresh[key])
            # (b) substring relations among all surrogates
            all_s = sorted(self.by_surr)
            for a, b in zip(all_s, all_s[1:]):
                if b.startswith(a):
                    bad.add(self.by_surr[a] if a in fresh else self.by_surr[b])
            joined_parts, starts = [], {}
            pos = 0
            for s in all_s:
                starts[pos] = s
                joined_parts.append(s)
                pos += len(s) + 1
            joined = "\x00".join(joined_parts)
            m_all = Matcher(self.by_surr)
            order = sorted(starts)
            for st, _e, key in m_all.overlapping(joined):
                if starts.get(st) == key:
                    continue
                # key occurs inside another surrogate: redraw whichever of the two is fresh
                container = self._item_at(starts, order, st)
                if key in fresh:
                    bad.add(fresh[key])
                elif container is not None and container in self.by_surr:
                    bad.add(self.by_surr[container])
            if not bad:
                return
            self.stats["batch_redraw"] += len(bad)
            for v in sorted(bad):
                self.redraw(v)
            pending = []      # redraw() checks one by one; nothing left for another bulk round

    @staticmethod
    def _item_at(starts: dict[int, str], order: list[int], pos: int) -> str | None:
        i = bisect.bisect_right(order, pos) - 1
        return starts[order[i]] if i >= 0 else None

    # ------------------------------------------------------------------ drawing

    def _draw(self, value: str, info: _Info) -> _Draw:
        if self.style == "tag" or len(value) < MIN_FPS_LEN:
            # a format-preserving surrogate of a few characters ("A", "k7") occurs all over the corpus and inside
            # every other surrogate, so restore could never tell it apart: very short values always get a tag
            # the tag's counter and salt are checked like any other stand-in: "0003" must not come back as the
            # counter of the next value's tag
            d = _Draw(self._tag_text(info.kind), n_random=4, fixed_run=99, typed=True)
            for _ in range(MAX_TRIES):
                if self._ok_local(value, info, d):
                    break
                d = _Draw(self._tag_text(info.kind), n_random=4, fixed_run=99, typed=True)
            return d
        gen = self._generator(value, info)
        for _ in range(MAX_TRIES):
            try:
                d = gen()
            except Exception:  # noqa: BLE001  a typed generator that cannot handle the value
                self.stats["gen_error"] += 1
                gen = lambda: self._fps_draw(value, info)  # noqa: E731
                continue
            if d is None:
                break
            if self._ok_local(value, info, d):
                return d
        self.stats["tag_fallback"] += 1
        for _ in range(MAX_TRIES):
            t = self._tag_text(info.kind)
            if t not in self.by_surr:
                return _Draw(t, n_random=4, fixed_run=99, typed=True)
        raise RuntimeError("tag space exhausted")

    def _generator(self, value: str, info: _Info):
        kind = info.kind
        v = value
        if _IPV4.fullmatch(v) and all(int(x) <= 255 for x in _IPV4.fullmatch(v).groups()):
            return lambda: self._ipv4()
        if kind in ("ip", "cidr", "host", "generic") and _CIDR4.fullmatch(v):
            return lambda: self._cidr4(v)
        if kind in ("ip", "cidr") and _CIDR6.fullmatch(v):
            return lambda: self._cidr6(v)
        if kind == "ip" and _IPV6.fullmatch(v) and v.count(":") >= 2:
            return lambda: self._ipv6(v)
        if (kind == "email" or (kind == "generic" and "@" in v)) and _EMAIL.fullmatch(v):
            return lambda: self._email(v)
        if kind == "host" and _HOST.fullmatch(v):
            return lambda: self._host(v)
        if kind == "phone" and _PHONE.fullmatch(v) and sum(c.isdigit() for c in v) >= 6:
            return lambda: self._phone(v)
        if kind == "iban" and _IBAN.fullmatch(v.replace(" ", "").upper()):
            return lambda: self._iban(v)
        if kind == "person" and _NAME_WORD.search(v):
            return lambda: self._person(v)
        if kind == "address":
            return lambda: self._address(v)
        if info.encoding in ("b64", "b64url", "hex", "charcodes"):
            return lambda: self._encoded(v, info)
        return lambda: self._fps_draw(v, info)

    # ------------------------------------------------------------------ FPS

    def fps(self, value: str, *, hexmode: bool = False, first_nonzero: bool = False, keep: int = 0,
            urlenc: bool = False, vary: bool = False, unquoted: bool = False) -> _Draw:
        """Random stand-in for ``value`` that keeps its alphabet and roughly its length, not its shape.

        Letters and digits are drawn from the union of the classes the value uses (upper, lower, digits), so a
        capital does not stay a capital in its place; each class the value has still occurs. Other characters
        are kept, because the text around the value tolerated exactly these. ``vary`` (free-form credentials)
        also moves the punctuation and changes the length by a character or two. Hex values, escape sequences,
        %XX bytes and the kept prefix stay in their format. ``unquoted``: the first character keeps its class,
        so a bare word stays a word and a number a number."""
        rng = self.rng
        # [kind, text]: U/L/D = slot to draw, S = punctuation that may move, A = punctuation that stays where it
        # is, F = fixed structure (separator, escape), R = drawn
        units: list[list] = []
        n = len(value)
        i = keep
        hex_up = hexmode and any(c in "ABCDEF" for c in value)
        hex_lo = hexmode and any(c in "abcdef" for c in value)
        first_digit = True
        while i < n:
            c = value[i]
            if c == "\\" and i + 1 < n:
                m = ESC.match(value, i)
                if m:
                    seq = m.group()
                    t = seq[1]
                    if t in "xuU" and len(seq) > 2:
                        digits = seq[2:]
                        pool = HEX_UP if any(ch in "ABCDEF" for ch in digits) else HEX_LO
                        new = "0" * (len(digits) - 2) + rng.choice("234567") + rng.choice(pool)
                        units.append(["F", "\\" + t + new[:-2]])
                        units.append(["R", new[-2:]])
                    else:
                        units.append(["F", seq])
                    i = m.end()
                    continue
            if urlenc and c == "%" and i + 2 < n + 1 and value[i + 1:i + 3] and \
                    all(ch in HEX_LO + HEX_UP for ch in value[i + 1:i + 3]) and len(value[i + 1:i + 3]) == 2:
                pool = HEX_UP if any(ch in "ABCDEF" for ch in value[i + 1:i + 3]) else HEX_LO
                units.append(["F", "%"])
                units.append(["R", rng.choice("234567") + rng.choice(pool)])
                i += 3
                continue
            o = ord(c)
            if hexmode and (c in HEX_LO or c in HEX_UP):
                if c in DG:
                    pool = HEX_UP if hex_up and not hex_lo else HEX_LO if hex_lo else DG
                else:
                    pool = HEX_UP if c.isupper() else HEX_LO
                ch = rng.choice(pool)
                if first_nonzero and first_digit and i == 0 and ch == "0":
                    ch = rng.choice("123456789")
                units.append(["R", ch])
            elif 65 <= o <= 90:
                units.append(["U", None])
            elif 97 <= o <= 122:
                units.append(["L", None])
            elif 48 <= o <= 57:
                units.append(["D", None])
            elif 0xDC80 <= o <= 0xDCFF:                   # undecodable byte -> plain ASCII letter
                units.append(["R", rng.choice(LO)])
            elif o > 127 and c.isalpha():
                pool = _script_pool(o & ~0x3F, c.islower(), c.isupper())
                units.append(["R", rng.choice(pool)] if len(pool) >= 2 else ["F", c])
            else:
                units.append(["S" if c in _MOVABLE else "A" if c in _ANCHORED else "F", c])
            first_digit = False
            i += 1
        self._fill_slots(units, vary and not keep, unquoted or first_nonzero, first_nonzero and keep == 0)
        text = value[:keep] + "".join(u[1] for u in units)
        rand = [False] * keep
        for kind, t in units:
            rand.extend([kind == "R"] * len(t))
        n_random = sum(rand)
        run = best = 0
        for r in rand:
            run = 0 if r else run + 1
            if run > best:
                best = run
        return _Draw(text, n_random=n_random, fixed_run=best)

    def _fill_slots(self, units: list[list], vary: bool, keep_first_class: bool, first_nonzero: bool) -> None:
        """Draw the letter / digit slots of ``fps`` in place (kind U/L/D -> R)."""
        rng = self.rng
        pools = {"U": UP, "L": LO, "D": DG}
        slots = [k for k, u in enumerate(units) if u[0] in pools]
        if not slots:
            return
        orig = [units[k][0] for k in slots]
        classes = sorted(set(orig))
        pool = "".join(pools[c] for c in classes)
        structured = any(u[0] == "F" for u in units)       # separators, escapes, quotes: positions carry meaning
        if vary and not structured:
            # free-form credential: the length moves by a character or two ...
            delta = rng.choice((-1, 0, 1, 1, 2)) if len(slots) >= 7 else rng.choice((0, 1, 1, 2))
            for _ in range(abs(delta)):
                if delta > 0:
                    # not right after $ # @ % & |: what follows such a sign can change its meaning
                    places = [k for k in range(1, len(units) + 1) if units[k - 1][0] != "A"]
                    units.insert(rng.choice(places) if places else len(units), [rng.choice(orig), None])
                elif len(slots) > 5:
                    units.pop(rng.choice(slots[1:]))
                slots = [k for k, u in enumerate(units) if u[0] in pools]
            # ... and the punctuation does not stay where it was (never first: a leading sign has a meaning of
            # its own in YAML and in shells)
            marks = [u for u in units if u[0] == "S"]
            if marks and not (units[0][0] == "S"):
                rest = [u for u in units if u[0] != "S"]
                for mk in marks:
                    places = [k for k in range(1, len(rest) + 1) if rest[k - 1][0] != "A"]
                    rest.insert(rng.choice(places) if places else len(rest), mk)
                units[:] = rest
            slots = [k for k, u in enumerate(units) if u[0] in pools]
        first = slots[0]
        first_kind = units[first][0]
        lead = first == 0 and keep_first_class               # a bare word stays a word, a number a number
        want = [units[k][0] for k in slots]
        for attempt in range(8):
            drawn = []
            for k in slots:
                if k == first and lead:
                    ch = rng.choice("123456789" if first_nonzero and first_kind == "D" else
                                    pools[first_kind] if first_kind == "D" else
                                    "".join(pools[c] for c in classes if c != "D") or pools[first_kind])
                else:
                    ch = rng.choice(pool)
                drawn.append(ch)
            got = ["U" if ch in UP else "L" if ch in LO else "D" for ch in drawn]
            if len(slots) >= len(classes) and set(got) != set(classes):
                continue                                     # every class of the value occurs
            if len(classes) > 1 and len(slots) >= 4 and got == want and attempt < 7:
                continue                                     # not the same shape again by chance
            break
        for k, ch in zip(slots, drawn):
            units[k] = ["R", ch]
        for u in units:
            if u[0] in ("S", "A"):
                u[0] = "F"

    def _fps_draw(self, value: str, info: _Info) -> _Draw:
        core = value.replace("\\", "")
        hexmode = len(core) >= 8 and all(c in HEX_LO or c in HEX_UP for c in core) and \
            (len(core) >= 16 or (any(c.isdigit() for c in core) and any(c.isalpha() for c in core)))
        keep = 0
        if info.kind in ("token", "credential", "generic", "url_cred"):
            m = _PREFIX.match(value)
            if m and len(value) - m.end() >= 12:
                keep = m.end()
        first_nonzero = info.unquoted and bool(_NUMERIC.match(value))
        urlenc = info.encoding == "urlenc" or ("%" in value and re.search(r"%[0-9A-Fa-f]{2}", value) is not None)
        # free-form credentials (passwords) also change length and punctuation places; keys and tokens of a
        # fixed format keep their length, numbers stay numbers
        vary = not hexmode and not keep and not urlenc and info.kind in ("credential", "generic", "url_cred") \
            and not core.isdigit() and "\\" not in value and (
                VARY_MIN <= len(value) <= VARY_PLAIN_MAX
                or (len(value) <= VARY_MAX and any(c in _MOVABLE or c in _ANCHORED for c in value)))
        return self.fps(value, hexmode=hexmode, first_nonzero=first_nonzero, keep=keep, urlenc=urlenc,
                        vary=vary, unquoted=info.unquoted)

    # ------------------------------------------------------------------ typed

    def _tag_text(self, kind: str) -> str:
        self._tag_n += 1
        salt = "".join(self.rng.choice(LABEL) for _ in range(4))
        return f"AG_{TAG_TYPES.get(kind, 'SEC')}_{self._tag_n:04d}_{salt}"

    def _label(self, lo: int = 5, hi: int = 8) -> str:
        n = self.rng.randint(lo, hi)
        return self.rng.choice(LO) + "".join(self.rng.choice(LABEL) for _ in range(n - 1))

    def _zone_token(self, zone: str) -> str:
        tok = self._zones.get(zone)
        if tok is None:
            tok = self._zones[zone] = f"z{len(self._zones) + 1}"
        return tok

    def _ipv4(self) -> _Draw | None:
        blocks = ((192, 0, 2), (198, 51, 100), (203, 0, 113))
        while True:
            i = self._ip4_i
            self._ip4_i += 1
            if i < 3 * 155:
                a, b, c = blocks[i // 155]
                ip = f"{a}.{b}.{c}.{100 + i % 155}"
            else:
                j = i - 3 * 155
                third, host = divmod(j, 155)
                if third >= 128 * 2:
                    return None                            # pool exhausted -> tag style
                ip = f"198.{18 + third // 128}.{third % 128}.{100 + host}"
            if ip not in self.by_surr:
                return _Draw(ip, n_random=0, fixed_run=len(ip), typed=True)

    def _ipv6(self, value: str) -> _Draw:
        pool = HEX_UP if any(c in "ABCDEF" for c in value) else HEX_LO
        a = "".join(self.rng.choice(pool) for _ in range(4))
        b = "".join(self.rng.choice(pool) for _ in range(4))
        pre = "2001:DB8::" if pool is HEX_UP else "2001:db8::"
        return _Draw(f"{pre}{a}:{b}", n_random=8, fixed_run=10, typed=True)

    def _cidr4(self, value: str) -> _Draw | None:
        p = int(_CIDR4.fullmatch(value).group(2))
        if p < 15 or p > 32:
            return None
        if p >= 17:
            size = 1 << (32 - p)                          # addresses per network
            third_lo = 128 if p >= 24 else 0
            hi = self.rng.randint(0, 1)
            if p >= 24:
                third = self.rng.randint(third_lo, 255)
                fourth = self.rng.randrange(0, 256, size) if size < 256 else 0
            else:
                third = self.rng.randrange(0, 256, size >> 8)
                fourth = 0
            net = f"198.{18 + hi}.{third}.{fourth}/{p}"
        elif p == 16:
            net = f"198.{18 + self.rng.randint(0, 1)}.0.0/16"
        else:
            net = "198.18.0.0/15"
        return _Draw(net, n_random=0, fixed_run=len(net), typed=True)

    def _cidr6(self, value: str) -> _Draw | None:
        p = int(_CIDR6.fullmatch(value).group(2))
        if p < 32 or p > 128:
            return None
        g = "".join(self.rng.choice(HEX_LO) for _ in range(4))
        return _Draw(f"2001:db8:{g}::/{p}", n_random=4, fixed_run=10, typed=True)

    def _host(self, value: str) -> _Draw:
        tok = self._zone_token(zone_of(value))
        s = f"{self._label()}.{tok}.invalid" + ("." if value.endswith(".") else "")
        return _Draw(s, n_random=5, fixed_run=len(tok) + 9, typed=True)

    def _email(self, value: str) -> _Draw:
        m = _EMAIL.fullmatch(value)
        domain = m.group("domain")
        dots = _DOT_RE.findall(domain)
        dot = dots[0] if dots else "."
        labels = _DOT_RE.split(domain)
        zone = zone_of(".".join(labels))
        s = f"{self._label()}{m.group('at')}{self._zone_token(zone)}{dot}invalid"
        return _Draw(s, n_random=5, fixed_run=len(s) - 5, typed=True)

    def _phone(self, value: str) -> _Draw:
        keep = 0
        m = re.match(r"\+(\d{1,3})(?=\D)|00(\d{2})", value)
        if m:
            keep = m.end()
        elif value.startswith("+"):
            keep = min(3, len(value))
        out = [value[:keep]]
        for c in value[keep:]:
            out.append(self.rng.choice(DG) if c.isdigit() else c)
        s = "".join(out)
        return _Draw(s, n_random=sum(c.isdigit() for c in value[keep:]), fixed_run=keep + 2, typed=True)

    def _iban(self, value: str) -> _Draw:
        compact = value.replace(" ", "")
        cc = compact[:2].upper()
        bban = "".join(self.rng.choice(DG) if c.isdigit() else self.rng.choice(UP) for c in compact[4:])
        num = "".join(str(int(c, 36)) for c in bban + cc + "00")
        check = 98 - int(num) % 97
        new = f"{cc}{check:02d}{bban}"
        it = iter(new)
        s = "".join(" " if c == " " else next(it) for c in value)
        return _Draw(s, n_random=len(bban), fixed_run=2, typed=True)

    def _names(self):
        first = sorted(data.load("surrogate_first_names", lower=False)) or list(FALLBACK_FIRST)
        last = sorted(data.load("surrogate_last_names", lower=False)) or list(FALLBACK_LAST)
        return first, last

    @staticmethod
    def _case_like(word: str, src: str) -> str:
        core = src.rstrip(".")
        if len(core) > 1 and core.isupper():
            return word.upper()
        if core.islower():
            return word.lower()
        return word

    def _person(self, value: str) -> _Draw:
        first, last = self._names()
        words = list(_NAME_WORD.finditer(value))
        comma = value.find(",")
        last_first = len(words) >= 2 and 0 <= comma and words[0].end() <= comma < words[1].start()
        out, cur = [], 0
        for idx, w in enumerate(words):
            out.append(value[cur:w.start()])
            word = w.group()
            core = word.rstrip(".")
            if len(core) == 1:
                rep = self.rng.choice(UP)
            else:
                is_last = (idx == 0) if last_first else (idx == len(words) - 1 and len(words) >= 2) or len(words) == 1
                rep = self.rng.choice(last if is_last else first)
            rep = self._case_like(rep, word) + ("." if word.endswith(".") else "")
            out.append(rep)
            cur = w.end()
        out.append(value[cur:])
        s = "".join(out)
        return _Draw(s, n_random=0, fixed_run=len(s), typed=True)

    def _address(self, value: str) -> _Draw:
        s = f"Musterweg {self.rng.randint(1, 199)}"
        if re.search(r"\d{4,5}", value):
            s += (", " if "," in value else " ") + f"{self.rng.randint(10000, 99999)} Musterstadt"
        return _Draw(s, n_random=0, fixed_run=len(s), typed=True)

    def _encoded(self, value: str, info: _Info) -> _Draw:
        enc = info.encoding
        try:
            if enc in ("b64", "b64url"):
                url = enc == "b64url"
                if not (_B64URL_RE if url else _B64_RE).fullmatch(value):
                    raise ValueError
                core = value.rstrip("=")
                padded = core + "=" * (-len(core) % 4)
                raw = base64.b64decode(padded, altchars=b"-_" if url else None, validate=True)
                plain = raw.decode("utf-8")
                if not plain or not plain.isprintable():
                    raise ValueError
                d = self.fps(plain)
                b = d.text.encode("utf-8")
                s = (base64.urlsafe_b64encode(b) if url else base64.b64encode(b)).decode("ascii")
                if not value.endswith("="):
                    s = s.rstrip("=")
                return _Draw(s, n_random=d.n_random, fixed_run=d.fixed_run, decoded=d.text)
            if enc == "hex":
                raw = bytes.fromhex(value)
                plain = raw.decode("utf-8")
                if not plain or not plain.isprintable():
                    raise ValueError
                d = self.fps(plain)
                s = d.text.encode("utf-8").hex()
                if any(c in "ABCDEF" for c in value):
                    s = s.upper()
                return _Draw(s, n_random=d.n_random, fixed_run=d.fixed_run, decoded=d.text)
            if enc == "charcodes":
                nums = list(re.finditer(r"0[xX]([0-9A-Fa-f]+)|(\d+)", value))
                if not nums:
                    raise ValueError
                codes = [int(m.group(1), 16) if m.group(1) else int(m.group(2)) for m in nums]
                if not all(32 <= c < 127 for c in codes):
                    raise ValueError
                d = self.fps("".join(map(chr, codes)))
                out, cur = [], 0
                for m, ch in zip(nums, d.text):
                    out.append(value[cur:m.start()])
                    if m.group(1):
                        h = format(ord(ch), "x")
                        h = h.upper() if m.group(1).isupper() else h
                        out.append(m.group()[:2] + h.zfill(len(m.group(1))))
                    else:
                        out.append(str(ord(ch)))
                    cur = m.end()
                out.append(value[cur:])
                return _Draw("".join(out), n_random=d.n_random, fixed_run=d.fixed_run, decoded=d.text)
        except (ValueError, binascii.Error, UnicodeDecodeError):
            pass
        return self._fps_draw(value, info)


def corpus_contains(factory: Factory, s: str) -> bool:
    return s in factory.corpus


def log_stats(factory: Factory) -> None:
    if factory.stats:
        log("surrogates: " + " ".join(f"{k}={v}" for k, v in sorted(factory.stats.items())))
