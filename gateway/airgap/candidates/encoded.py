"""G7 decoder chain and G8 concatenation / split reconstruction (spec 7.1).

G7: base64, base64url, hex, char-code lists, \\x / \\u / octal escape runs and URL encoding. The span is the
encoded text (for char codes the number list only); ``Candidate.decoded`` holds the first decoded level,
``Candidate.encoding`` its encoding. Decoding goes at most two levels deep; both levels decide the kind.

G8: string literals joined by ``+ . .. || &``, implicit adjacency, ``join``/``concat``, format strings made
only of placeholders, template literals / f-strings made only of ``${x}`` / ``{x}``, and variables bound to a
literal in the same file. Every part becomes a candidate with its own span and the same ``group``;
``decoded`` holds the joined value (or its decoding, then ``encoding`` is set), so the joined value is
judged through G2-G7.
"""
from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

from ..model import Candidate, FileInfo, Token
from ..util import log
from . import KIND_RANK, TokIndex, Watch, _load, looks_random

# ================================================================================ decoding helpers

_ENC_RUN = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{8,4096}+={0,2}+(?![A-Za-z0-9+/_\-=])")
_HEX_FULL = re.compile(r"[0-9a-fA-F]+")
_B64_FULL = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")


def _printable(b: bytes) -> str | None:
    if len(b) < 4:
        return None
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    core = t.replace("\n", "").replace("\r", "").replace("\t", "")
    if not core or not core.isprintable():
        return None
    if not core.isascii():
        non = sum(1 for c in core if ord(c) > 127)
        if non > 0.1 * len(core):
            return None
    return t


def decode_hex(s: str) -> str | None:
    if len(s) < 8 or len(s) % 2:
        return None
    try:
        return _printable(bytes.fromhex(s))
    except ValueError:
        return None


def decode_b64(s: str) -> tuple[str, str] | None:
    """(decoded, 'b64' | 'b64url') or None."""
    core = s.rstrip("=")
    if len(core) < 6 or len(core) % 4 == 1:
        return None
    url = "-" in core or "_" in core
    if url and ("+" in core or "/" in core):
        return None
    pad = "=" * (-len(core) % 4)
    try:
        raw = base64.urlsafe_b64decode(core + pad) if url else base64.b64decode(core + pad, validate=True)
    except (binascii.Error, ValueError):
        return None
    t = _printable(raw)
    return (t, "b64url" if url else "b64") if t is not None else None


def _b64_plausible(s: str) -> bool:
    core = s.rstrip("=")
    if core.isdigit():
        return False
    has_d = any(c.isdigit() for c in core)
    has_u = any(c.isupper() for c in core)
    has_l = any(c.islower() for c in core)
    return (has_u and has_l) or (has_d and (has_u or has_l)) or s.endswith("=")


def decode_once(s: str) -> tuple[str, str] | None:
    """Decode a whole string as hex or base64 / base64url: (decoded, encoding) or None."""
    s = s.strip()
    if len(s) < 8:
        return None
    if _HEX_FULL.fullmatch(s):
        t = decode_hex(s)
        return (t, "hex") if t is not None else None
    if _B64_FULL.fullmatch(s) and _b64_plausible(s):
        return decode_b64(s)
    return None


def classify(text: str) -> str:
    """Kind of a decoded / joined value from the plain-text scanners (G2-G4 in cred, G10, G11)."""
    t = text.strip()
    if not t:
        return "generic"
    best = "generic"
    for name in ("cred", "net", "pii"):
        mod = _load(name)
        fn = getattr(mod, "scan_plain", None) if mod is not None else None
        if fn is None:
            continue
        try:
            spans = fn(t)
        except Exception:  # noqa: BLE001
            continue
        for s, e, k in spans or ():
            if k not in KIND_RANK:
                continue
            if name != "cred" and (e - s) < 0.5 * len(t):
                continue
            if KIND_RANK[k] > KIND_RANK[best]:
                best = k
    if best == "generic" and " " not in t and looks_random(t, quoted=True):
        best = "credential"
    return best


def _better(a: str, b: str) -> str:
    return b if KIND_RANK.get(b, 0) > KIND_RANK.get(a, 0) else a


def _decode_chain(s: str) -> tuple[str, str, str] | None:
    """(first decoded level, encoding, kind) for an encoded run, depth <= 2."""
    d1 = decode_once(s)
    if d1 is None:
        return None
    t1, enc = d1
    kind = classify(t1)
    d2 = decode_once(t1)
    if d2 is not None:
        kind = _better(kind, classify(d2[0]))
    return t1, enc, kind


# ================================================================================ G7

_CHARCODES = re.compile(r"(?<![\w.])(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})(?:[ \t]*+,[ \t]*+"
                        r"(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})){3,}+(?![\w.])")
_ESC_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}|\\[0-7]{3}){4,}+")
_ESC_ONE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\u\{([0-9a-fA-F]{1,6})\}|\\([0-7]{3})")
_HEXLIST = re.compile(r"(?<![\w.])(?:0[xX])?[0-9A-Za-z]{1,4}(?:[ \t]*+,[ \t]*+(?:0[xX])?[0-9A-Za-z]{1,4}){5,}+"
                      r"(?![\w.])")
_EOL_REST = re.compile(r"[ \t]*(?:\r|\n|$)")
_URLENC = re.compile(r"(?<![\w%.~+\-])[\w.~+\-]*+(?:%[0-9A-Fa-f]{2}[\w.~+\-]*+){2,}+")


def decode_charcodes(s: str) -> str | None:
    out = []
    for part in s.split(","):
        p = part.strip()
        try:
            v = int(p, 16) if p[:2] in ("0x", "0X") else int(p)
        except ValueError:
            return None
        if not 32 <= v <= 126:
            return None
        out.append(chr(v))
    t = "".join(out)
    return t if len(t) >= 4 else None


def decode_escapes(s: str) -> str | None:
    raw = bytearray()
    chars = []
    only_bytes = True
    for m in _ESC_ONE.finditer(s):
        if m.group(1) is not None:
            v = int(m.group(1), 16)
            raw.append(v)
            chars.append(chr(v))
        elif m.group(4) is not None:
            v = int(m.group(4), 8)
            if v > 255:
                return None
            raw.append(v)
            chars.append(chr(v))
        else:
            only_bytes = False
            try:
                chars.append(chr(int(m.group(2) or m.group(3), 16)))
            except (ValueError, OverflowError):
                return None
    if only_bytes:
        return _printable(bytes(raw))
    t = "".join(chars)
    return t if len(t) >= 4 and t.isprintable() else None


def _g7(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    text = fi.text
    rel = fi.rel
    for m in _ENC_RUN.finditer(text):
        if not w.ok():
            return
        s, e = m.span()
        v = m.group()
        core = v.rstrip("=")
        if _HEX_FULL.fullmatch(core):
            if len(core) < 8 or len(core) % 2:
                continue                           # all-digit runs stay: hex of hex text is all digits
        elif not _b64_plausible(v):
            continue
        r = _decode_chain(v)
        if r is None:
            continue
        t1, enc, kind = r
        out.append(Candidate(rel, s, e, v, kind, {"G7"}, "", decoded=t1, encoding=enc))
    if "," in text:
        for m in _CHARCODES.finditer(text):
            if not w.ok():
                return
            t = decode_charcodes(m.group())
            if t is None:
                continue
            kind = classify(t)
            d2 = decode_once(t)
            if d2 is not None:
                kind = _better(kind, classify(d2[0]))
            out.append(Candidate(rel, m.start(), m.end(), m.group(), kind, {"G7"}, "", decoded=t,
                                 encoding="charcodes"))
        for m in _HEXLIST.finditer(text):
            if not w.ok():
                return
            items = [x.strip() for x in m.group().split(",")]
            digits = sum(1 for x in items if any(c.isdigit() for c in x))
            if digits * 2 < len(items) or all(x.isdigit() for x in items):
                continue                           # decimal lists are char codes or plain numbers
            e = m.end()
            if text[e:e + 1] == "," and _EOL_REST.match(text, e + 1):
                e += 1                             # list continues on the next line
            out.append(Candidate(rel, m.start(), e, text[m.start():e], "generic", {"G7"}, ""))
    if "\\" in text:
        for m in _ESC_RUN.finditer(text):
            if not w.ok():
                return
            t = decode_escapes(m.group())
            if t is None:
                continue
            kind = classify(t)
            d2 = decode_once(t)
            if d2 is not None:
                kind = _better(kind, classify(d2[0]))
            out.append(Candidate(rel, m.start(), m.end(), m.group(), kind, {"G7"}, "", decoded=t,
                                 encoding="escapes"))
    if "%" in text:
        for m in _URLENC.finditer(text):
            if not w.ok():
                return
            v = m.group()
            try:
                t = unquote(v, errors="strict") if len(v) >= 6 else None
            except UnicodeDecodeError:  # percent-escapes that are not UTF-8: not a text value
                continue
            if not t or t == v or len(t) < 4:
                continue
            if not t.replace("\t", "").isprintable():
                continue
            kind = classify(t)
            d2 = decode_once(t)
            if d2 is not None:
                kind = _better(kind, classify(d2[0]))
            out.append(Candidate(rel, m.start(), m.end(), v, kind, {"G7"}, "", decoded=t, encoding="urlenc"))


# ================================================================================ G8

_ITEM = re.compile(r"[A-Za-z_$][\w$]*+(?:\.[A-Za-z_$][\w$]*+)*+|\.\.|\|\||\S")
_CONCAT = frozenset({"+", ".", "..", "||", "&"})
_STMT_END = re.compile(r"[ \t]*(?:[;,)\]}]|//|#|--|(?=[\r\n])|$)")
_PLACEHOLDERS = re.compile(r"(?:%[sdvqr]|%\(\w+\)s|\{\d*\}|\{:[^{}]*\})+")
_PH_ONE = re.compile(r"%[sdvqr]|%\(\w+\)s|\{\d*\}|\{:[^{}]*\}")
_TEMPLATE = re.compile(r"(?:\$?\{[A-Za-z_$][\w$.]*\})+")
_TEMPLATE_ONE = re.compile(r"\$?\{([A-Za-z_$][\w$.]*)\}")
_JOIN_WORDS = ("join(", "Join(", "concat(", "implode(", "join (", "concat (")
_LHS = re.compile(r"""(?<![\w$.\-@])(?P<lhs>[A-Za-z_$@][\w$.\-]*+)["'\]]?[ \t]*(?::=|=>|\+=|=|:)[ \t]*(?:[(\[{][ \t]*)*"""
                  r"""(?:[fFrRbB$@]?["'`])?$""")
_DECL = re.compile(r"^(?:const|let|var|final|static|private|public|protected|readonly|val|my|local|export|"
                   r"String|string|str)$")
_G8_FMTS = ("code", "shell", "hcl", "dockerfile")
_MAX_VARS = 5000


def _simple_name(ident: str) -> str:
    s = ident.strip().strip("\"'`")
    for sep in ("->", "::"):
        s = s.rsplit(sep, 1)[-1]
    return s.rsplit(".", 1)[-1]


def _varmap(fi: FileInfo, lits: list[Token]) -> dict[str, Token]:
    """Names bound to exactly one string literal in this file (``X = "lit"``), last binding wins."""
    text = fi.text
    vm: dict[str, Token] = {}
    for t in lits:
        if not t.identifier:
            continue
        name = _simple_name(t.identifier)
        if not name or not (name[0].isalpha() or name[0] in "_$"):
            continue
        if not _STMT_END.match(text, t.end + len(t.quote)):
            continue
        vm[name] = t
        if len(vm) > _MAX_VARS:
            break
    return vm


def _resolve(item, vm: dict[str, Token]) -> Token | None:
    if item[0] == "lit":
        return item[1]
    if item[0] == "id":
        name = item[1]
        return vm.get(name) or vm.get(name.rsplit(".", 1)[-1])
    return None


def _items(text: str, ls: int, le: int, lits) -> list:
    """Line items: ('lit', Token, pos) | ('id', name, pos) | ('op', text, pos)."""
    items: list = []
    p = ls
    li = 0
    while li < len(lits) and lits[li][1] <= ls:
        li += 1
    while p < le:
        if li < len(lits) and lits[li][1] <= p:
            li += 1                                # a literal nested inside the one just taken (JSON in a string):
            continue                               # not a neighbour of it; _inner_chains looks at those
        if li < len(lits) and lits[li][0] <= p:
            if items and items[-1][0] == "id" and items[-1][3] == lits[li][0]:
                items.pop()                        # string prefix such as f, r, b, @, $
            items.append(("lit", lits[li][2], lits[li][0], lits[li][1]))
            p = max(p + 1, lits[li][1])
            li += 1
            continue
        c = text[p]
        if c == " " or c == "\t":
            p += 1
            continue
        hi = lits[li][0] if li < len(lits) else le
        m = _ITEM.match(text, p, hi)
        if not m:
            p += 1
            continue
        tok = m.group()
        kind = "id" if (tok[0].isalpha() or tok[0] in "_$") and tok not in ("$",) else "op"
        items.append((kind, tok, m.start(), m.end()))
        p = m.end()
    return items


def _concat_chains(items: list) -> list[list]:
    chains: list[list] = []
    cur: list = []
    need_operand = False
    for i, it in enumerate(items):
        if it[0] in ("lit", "id"):
            nxt = items[i + 1] if i + 1 < len(items) else None
            is_call = it[0] == "id" and nxt is not None and nxt[0] == "op" and nxt[1] in "(["
            if is_call:
                if len(cur) >= 2:
                    chains.append(cur)
                cur, need_operand = [], False
                continue
            if cur and not need_operand:
                if it[0] == "lit" and cur[-1][0] == "lit":
                    cur.append(it)                 # implicit adjacency "a" "b"
                    continue
                if len(cur) >= 2:
                    chains.append(cur)
                cur = [it]
                continue
            cur.append(it)
            need_operand = False
        elif it[0] == "op" and it[1] in _CONCAT and cur and not need_operand:
            need_operand = True
        else:
            if len(cur) >= 2:
                chains.append(cur)
            cur, need_operand = [], False
    if len(cur) >= 2:
        chains.append(cur)
    return chains


def _special_chains(text: str, ls: int, le: int, items: list) -> list[list]:
    """join/concat calls, placeholder-only format strings and template literals on one line."""
    chains = []
    line = text[ls:le]
    if any(wd in line for wd in _JOIN_WORDS):
        eq = next((i for i, it in enumerate(items) if it[0] == "op" and it[1] in ("=", ":")), -1)
        ops = [it for it in items[eq + 1:] if it[0] in ("lit", "id") and
               not (it[0] == "lit" and it[1].end - it[1].start <= 1)]
        if len(ops) >= 2:
            chains.append(ops)
    for i, it in enumerate(items):
        if it[0] != "lit":
            continue
        tok = it[1]
        content = text[tok.start:tok.end]
        if _PLACEHOLDERS.fullmatch(content) and len(_PH_ONE.findall(content)) >= 2:
            ops = [x for x in items[i + 1:] if x[0] in ("lit", "id") and x[1] not in ("format", "Sprintf")]
            if len(ops) >= 2:
                chains.append(ops)
        elif "{" in content and _TEMPLATE.fullmatch(content):
            names = _TEMPLATE_ONE.findall(content)
            if len(names) >= 2:
                chains.append([("id", nm, tok.start, tok.end) for nm in names])
    return chains


_PLUS_GAP = re.compile(r"[ \t]*\+[ \t]*")


def _inner_chains(text: str, ls: int, le: int, lits: list) -> list[list]:
    """'+' chains of the literals nested in a line of a larger literal (``'k': 'abc' + 'def'`` on a docstring
    line): the enclosing literal hides them from the item scan. Only pieces joined by an explicit '+' count;
    neighbouring values of one nested JSON text are separate values, not a split one."""
    inner = [x for x in lits if not any(y is not x and x[2].start <= y[2].start and y[2].end <= x[2].end
                                        for y in lits)]
    if len(inner) == len(lits) or len(inner) < 2:
        return []
    out: list[list] = []
    for chain in _concat_chains(_items(text, ls, le, inner)):
        run = [chain[0]]
        for prev, it in zip(chain, chain[1:]):
            if prev[0] == it[0] == "lit" and _PLUS_GAP.fullmatch(text, prev[3], it[2]):
                run.append(it)
                continue
            if len(run) >= 2:
                out.append(run)
            run = [it]
        if len(run) >= 2:
            out.append(run)
    return out


def _lhs(text: str, ls: int, pos: int) -> str:
    m = _LHS.search(text, ls, pos)
    if not m:
        return ""
    name = m.group("lhs")
    return "" if _DECL.match(name) else name


def _g8(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    if fi.fmt not in _G8_FMTS:
        return
    text = fi.text
    lits = [t for t in idx.toks if t.role == "string_literal"]
    if not lits:
        return
    vm = _varmap(fi, lits)
    by_line: dict[int, list] = {}
    for t in lits:
        ln = fi.line_of(t.start) if fi.line_starts else 1
        by_line.setdefault(ln, []).append((t.start - len(t.quote), t.end + len(t.quote), t))
    lines = {ln for ln, v in by_line.items() if len(v) >= 2}
    if vm:
        ident_rx = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*+(?:\.[A-Za-z_$][\w$]*+)*+")
        counts: dict[int, int] = {}
        for gs, ge in idx.gaps(0, len(text)):
            for m in ident_rx.finditer(text, gs, ge):
                if not w.ok():
                    return
                nm = m.group()
                if nm in vm or nm.rsplit(".", 1)[-1] in vm:
                    ln = fi.line_of(m.start()) if fi.line_starts else 1
                    counts[ln] = counts.get(ln, 0) + 1
        for ln, c in counts.items():
            if c + len(by_line.get(ln, ())) >= 2:
                lines.add(ln)
    seen_groups: set = set()
    for ln in sorted(lines):
        if not w.ok():
            return
        ls, le = fi.line_span(ln) if fi.line_starts else (0, len(text))
        if le - ls > 20000:
            continue
        items = _items(text, ls, le, by_line.get(ln, []))
        chains = _concat_chains(items) + _special_chains(text, ls, le, items)
        chains += _inner_chains(text, ls, le, by_line.get(ln, []))
        for chain in chains:
            parts = []
            for it in chain:
                t = _resolve(it, vm)
                if t is not None and all(t is not p for p in parts):
                    parts.append(t)
            if len(parts) < 2:
                continue
            key = tuple((p.start, p.end) for p in parts)
            if key in seen_groups:
                continue
            seen_groups.add(key)
            _emit_split(fi, parts, _lhs(text, ls, chain[0][2]), out)


def _emit_split(fi: FileInfo, parts: list[Token], lhs: str, out: list) -> None:
    text = fi.text
    joined = "".join(text[p.start:p.end] for p in parts)
    if len(joined) < 6:
        return
    group = f"split:{fi.rel}:{parts[0].start}"
    kind = classify(joined)
    decoded, encoding = joined, ""
    d1 = decode_once(joined)
    if d1 is not None:
        decoded, encoding = d1
        kind = _better(kind, classify(decoded))
        d2 = decode_once(decoded)
        if d2 is not None:
            kind = _better(kind, classify(d2[0]))
    if kind == "generic" and lhs:
        cred = _load("cred")
        if cred is not None and cred.credential_stem(lhs):
            kind = "credential"
    for p in parts:
        if p.end - p.start < 2:
            continue
        out.append(Candidate(fi.rel, p.start, p.end, text[p.start:p.end], kind, {"G8"}, "",
                             identifier=lhs or p.identifier, group=group, decoded=decoded, encoding=encoding))


# ================================================================================ driver

def generate(fi: FileInfo, tokens: list[Token], budget: float | None = None,
             index: TokIndex | None = None) -> list[Candidate]:
    """G7 and G8 for one file (nothing for restricted files)."""
    if fi.restricted:
        return []
    idx = index if index is not None else TokIndex(tokens)
    out: list[Candidate] = []
    for name, fn in (("G7", _g7), ("G8", _g8)):
        w = Watch(budget)
        try:
            fn(fi, idx, out, w)
        except Exception as exc:  # noqa: BLE001
            log(f"encoded.{name} failed on {fi.rel}: {type(exc).__name__}", "warn")
        if w.expired:
            log(f"encoded.{name} hit its time budget on {fi.rel}", "warn")
    return out
