"""Lexers: ``lex(fi) -> list[Token]`` (spec 7.1 G1, 7.2, 10.2).

Single-pass hand written scanners per format family. Every Token lies within one line, excludes its quotes
and has exact offsets into ``fi.text``. The module never raises: a failing family lexer falls back to the
generic lexer, and a final validation pass drops any token that would violate the invariants.
"""
from __future__ import annotations

import bisect
import json
import re
from functools import lru_cache

from .filetypes import long_line_spans, prose_like, view_without_long
from .model import FileInfo, Token
from .util import log

MAX_CSV_TOKENS = 400_000

_NL_PIECE = re.compile(r"[^\r\n]+")
_EOL = re.compile(r"[\r\n]")
_WS = " \t\r\n"


# ---------------------------------------------------------------------------------------------
# emit helpers
# ---------------------------------------------------------------------------------------------
_PAIR = re.compile(r"(?:export[ \t]+)?([A-Za-z_][\w.\-]*)[ \t]*(?:=(?!=)|:(?=[ \t]))[ \t]*")
# ``"abc" + "def"``: string literals joined with '+' (a value split in two to hide it). Inside a config text held by
# a code literal the pair reader would see one value from the first to the last quote; the pieces are emitted as
# literals of their own so that the split generator (G8) joins them and decides them as one value.
_QCAT = re.compile(r"""(?P<q>["'])[^"'\\\r\n]*+(?P=q)(?:[ \t]*+\+[ \t]*+(?P=q)[^"'\\\r\n]*+(?P=q))++""")
_QCAT_PIECE = {q: re.compile(q + r"([^\"'\\\r\n]*+)" + q) for q in ('"', "'")}


def _concat_pieces(text: str, s: int, e: int) -> list[tuple[int, int, str]] | None:
    """(start, end, quote) of each piece when text[s:e] (a trailing ',' or ';' allowed) is a '+' chain of quoted
    literals with at least two non-empty pieces, else None."""
    while e > s and text[e - 1] in ",; \t":
        e -= 1
    m = _QCAT.fullmatch(text, s, e)
    if m is None:
        return None
    q = m.group("q")
    out = [(pm.start(1), pm.end(1), q) for pm in _QCAT_PIECE[q].finditer(text, s, e) if pm.end(1) > pm.start(1)]
    return out if len(out) >= 2 else None


def _has_break(text: str, s: int, e: int) -> bool:
    return text.find("\n", s, e) >= 0 or text.find("\r", s, e) >= 0


def _emit_lit(out: list, text: str, s: int, e: int, ident: str, quote: str, raw: bool, kp: str = "",
              role: str = "string_literal", pairs: bool = False, group: str = "") -> None:
    """Emit a literal [s, e); a literal containing line breaks becomes one trimmed token per non-blank line."""
    if e <= s:
        return
    if not _has_break(text, s, e):
        out.append(Token(s, e, role, ident, kp, quote, raw, group))
        return
    g = group or f"m{s}"
    for m in _NL_PIECE.finditer(text, s, e):
        ps, pe = m.start(), m.end()
        while ps < pe and text[ps] in " \t\f\v":
            ps += 1
        while pe > ps and text[pe - 1] in " \t\f\v":
            pe -= 1
        if pe <= ps:
            continue
        if pairs:
            pm = _PAIR.match(text, ps, pe)
            if pm and pm.end() < pe:
                pieces = _concat_pieces(text, pm.end(), pe)
                if pieces is not None:
                    for cs, ce, cq in pieces:
                        out.append(Token(cs, ce, "string_literal", pm.group(1), kp, cq, raw, g))
                    continue
                vs, ve, q = pm.end(), pe, ""
                if ve - vs >= 2 and text[vs] in "\"'" and text[ve - 1] == text[vs]:
                    q = text[vs]
                    vs += 1
                    ve -= 1
                if ve > vs:
                    out.append(Token(vs, ve, "config_value", pm.group(1), kp, q, raw or q == "'", g))
                    continue
        out.append(Token(ps, pe, role, ident, kp, quote, raw, g))


def _emit_comment(out: list, text: str, s: int, e: int, group: str = "") -> None:
    """Comment text [s, e) without markers: one token per line, decoration-only pieces dropped."""
    if e <= s:
        return
    first = True
    multi = _has_break(text, s, e)
    g = group or (f"c{s}" if multi else "")
    for m in _NL_PIECE.finditer(text, s, e):
        ps, pe = m.start(), m.end()
        while ps < pe and text[ps] in " \t\f\v":
            ps += 1
        if not first or (ps < pe and text[ps] == "*"):
            while ps < pe and text[ps] in "* \t":
                ps += 1
        first = False
        while pe > ps and text[pe - 1] in " \t\f\v":
            pe -= 1
        if pe <= ps:
            continue
        if not any(ch.isalnum() for ch in text[ps:pe]):
            continue
        out.append(Token(ps, pe, "comment", "", "", "", False, g))


def _line_comment(out: list, text: str, s: int, e: int, marker: str) -> None:
    """Single line comment body: [s, e) is after the marker."""
    ch = marker[-1]
    while s < e and text[s] == ch:
        s += 1
    while s < e and text[s] in " \t":
        s += 1
    while e > s and text[e - 1] in " \t":
        e -= 1
    if e > s and any(c.isalnum() for c in text[s:e]):
        out.append(Token(s, e, "comment"))


# ---------------------------------------------------------------------------------------------
# identifier look-back
# ---------------------------------------------------------------------------------------------
_CMP_OPS = ("==", "!=", "===", "!==")


def _compared_name(text: str, i: int, lim: int) -> str:
    """``left == "lit"`` / ``left != "lit"`` (``i`` = last char of the operator): the name of the compared operand
    (the caller keeps it only when it is a credential name: a password compared against a literal is that password),
    i.e. the last component of a member chain (``cfg.Password``), the quoted key of a subscript (``h["X-Token"]``)
    or the single name inside a conversion call (``string(pass)``); '' for anything else."""
    j = i
    while j >= lim and text[j] in "=!":
        j -= 1
    if text[j + 1:i + 1] not in _CMP_OPS:
        return ""
    while j >= lim and text[j] in " \t":
        j -= 1
    if j < lim:
        return ""
    c = text[j]
    if c == "]":
        k = text.rfind("[", lim, j)
        if k < 0:
            return ""
        inner = text[k + 1:j].strip()
        if len(inner) >= 3 and inner[0] in "\"'" and inner[-1] == inner[0] and len(inner) <= 82 \
                and "\n" not in inner and "\r" not in inner:
            return inner[1:-1]
        return ""
    if c == ")":
        k = text.rfind("(", lim, j)
        if k < 0 or not _IDENT_CHAIN_RX.fullmatch(text, k + 1, j):
            return ""
        j -= 1
    e = j
    while j >= lim and (text[j].isalnum() or text[j] in "_$"):
        j -= 1
    name = text[j + 1:e + 1].lstrip("$")
    if not name or name[0].isdigit() or (j >= lim and text[j] in "\"'`"):
        return ""
    return name


_IDENT_CHAIN_RX = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
# value wrappers: a type constructor (``SecretStr("v")``, ``types.StringValue("v")``) or a byte / encoding
# conversion; lookups that take a *name* (getenv, get, getattr, require, ...) start lower-case and are not here
_WRAP_FUNCS = frozenset({"byte", "bytes", "str", "string", "b64encode", "b64decode", "urlsafe_b64encode",
                         "urlsafe_b64decode", "frombytes"})
# PascalCase functions and methods (Go, C#) that look something up or build something from a name / pattern
_WRAP_VERBS = re.compile(r"(?:Get|Must|Select|Create|Find|Load|Read|Parse|Lookup|Compile|Enumerate|Fetch|Resolve|Query|"
                         r"Open|Canonical|Format|Split|Join|Match|Quote|Escape|Replace|Translate|Has|Is|Contains|"
                         r"Remove|Delete|Register|Resource|Env)(?![a-z])")
_WRAP_DENY = frozenset({"path", "url", "uri", "file", "regex", "regexp", "pattern", "symbol", "error", "exception",
                        "date", "datetime", "decimal", "uuid", "guid", "version", "duration", "color", "image"})
_CALLEE = re.compile(r"(?:\[\])?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
_NEW_KW = re.compile(r"(?<![\w$])(?:new|await)[ \t]+$")


def _wrapped_name(text: str, ls: int, after: int, lo: int, hyphen: bool, go: bool) -> str:
    """``name = Wrapper("lit")`` / ``name: types.StringValue("lit")``: the literal is the only argument of a value
    wrapper whose result is assigned to a credential ``name``; returns that name ('' otherwise). ``after`` = end of
    the literal's closing quote."""
    i = ls - 1
    while i >= lo and text[i] in " \t":
        i -= 1
    if i < lo or text[i] != "(":
        return ""
    k, n = after, len(text)
    while k < n and text[k] in " \t":
        k += 1
    if k >= n or text[k] != ")":
        return ""
    m = _CALLEE.search(text, max(lo, i - 120), i)
    if m is None:
        return ""
    last = m.group().rsplit(".", 1)[-1].lstrip("[]")
    if not last or last.lower() in _WRAP_DENY or last.lower().endswith(("error", "exception")):
        return ""
    if not (last[0].isupper() or last in _WRAP_FUNCS) or _WRAP_VERBS.match(last):
        return ""
    st = m.start()
    nk = _NEW_KW.search(text, max(lo, st - 12), st)
    if nk is not None:
        st = nk.start()
    name = ident_before(text, st, lo, hyphen, go)
    if not name or not _cred_name(name):
        return ""          # only a credential name is worth the hop: wrapped neutral values stay anonymous
    return name


def _cred_name(name: str) -> bool:
    from .candidates.cred import credential_stem      # lazy: lexers stay importable on their own
    return credential_stem(name) > 0
def ident_before(text: str, p: int, lo: int, hyphen: bool = False, go: bool = False) -> str:
    """Name that the literal starting at ``p`` is assigned / passed to ('' when there is none)."""
    lim = max(lo, p - 500)
    i = p - 1
    while i >= lim and text[i] in _WS:
        i -= 1
    if i < lim:
        return ""
    c = text[i]
    assign = False
    if c == "=":
        if i > lim and text[i - 1] in "=!":
            name = _compared_name(text, i, lim)
            return name if name and _cred_name(name) else ""
        if i > lim and text[i - 1] in "=!<>":
            return ""
        assign = True
        i -= 1
        while i >= lim and text[i] in ":+|?&.-*/%^":
            i -= 1
    elif c == ">" and i > lim and text[i - 1] == "=":
        i -= 2
    elif c == ":":
        if i > lim and text[i - 1] == ":":
            return ""
        i -= 1
    else:
        return ""
    while i >= lim and text[i] in _WS:
        i -= 1
    if i < lim:
        return ""
    c = text[i]
    if c in "\"'`":
        j = text.rfind(c, lim, i)
        if j < 0:
            return ""
        key = text[j + 1:i]
        if "\n" in key or "\r" in key or len(key) > 80 or not key.strip():
            return ""
        return key
    if c == "]":
        j = text.rfind("[", lim, i)
        if j < 0:
            return ""
        inner = text[j + 1:i].strip()
        if len(inner) >= 2 and inner[0] in "\"'" and inner[-1] == inner[0]:
            inner = inner[1:-1]
            return inner if inner and len(inner) <= 80 else ""
        return ""
    j = i
    while j >= lim and (text[j].isalnum() or text[j] in "_$@" or (hyphen and text[j] == "-")):
        j -= 1
    name = text[j + 1:i + 1]
    if not name:
        return ""
    k = j
    if assign:
        while k >= lim and text[k] in " \t&*?":
            k -= 1
        if k >= lim and text[k] == ":" and not (k > lim and text[k - 1] == ":"):
            # typed declaration `name: Type = value`
            k -= 1
            while k >= lim and text[k] in " \t":
                k -= 1
            e2 = k
            while k >= lim and (text[k].isalnum() or text[k] in "_$@"):
                k -= 1
            if e2 > k:
                name = text[k + 1:e2 + 1]
        elif go and k >= lim and (text[k].isalnum() or text[k] == "_"):
            # go: `var name Type = value`
            e2 = k
            while k >= lim and (text[k].isalnum() or text[k] == "_"):
                k -= 1
            y = text[k + 1:e2 + 1]
            while k >= lim and text[k] in " \t":
                k -= 1
            e3 = k
            while k >= lim and (text[k].isalnum() or text[k] == "_"):
                k -= 1
            if y and text[k + 1:e3 + 1] in ("var", "const"):
                name = y
    name = name.lstrip("$@")
    if not name or name.isdigit():
        return ""
    return name


# ---------------------------------------------------------------------------------------------
# code scanner (C family, Python, Ruby, PHP, shell, SQL, Lua, HCL, ...)
# ---------------------------------------------------------------------------------------------
class _Cfg:
    def __init__(self, **kw):
        self.lc: tuple = ()
        self.bc: tuple | None = None
        self.nest = False
        self.sq = "none"        # esc1 | escM | char | rawM | sql | none
        self.dq = "esc1"        # esc1 | escM | sql | ps | none
        self.bt = ""            # '' | tpl | raw | escM | skip
        self.triple = ""        # '' | esc | raw
        self.triple_q = '"'
        self.prefix = False     # python string prefixes
        self.rust = self.cpp = self.cs = self.js = self.go = False
        self.ruby = False
        self.shell = False
        self.php = False
        self.lua = False
        self.css = False
        self.sql = False
        self.heredoc = ""       # '' | sh | ruby | php | ps
        self.interp = False     # ruby style "#{...}" inside double quotes
        self.hyphen = False
        for k, v in kw.items():
            setattr(self, k, v)
        chars = set()
        if self.dq != "none":
            chars.add('"')
        if self.sq != "none":
            chars.add("'")
        if self.bt:
            chars.add("`")
        for m in self.lc:
            chars.add(m[0])
        if self.bc:
            chars.add(self.bc[0][0])
        if self.heredoc:
            chars.add("\n")
            chars.add("<" if self.heredoc != "ps" else "@")
        if self.ruby:
            chars.update("%=")
        if self.shell:
            chars.add("=")
        if self.js:
            chars.add("/")
        if self.lua:
            chars.add("[")
        if self.sql:
            chars.add("$")
        self.cfirst = frozenset(m[0] for m in self.lc) | (frozenset(self.bc[0][0]) if self.bc else frozenset())
        cls = "".join(re.escape(c) for c in sorted(chars))
        self.special = re.compile("[" + cls + "]")
        self.special_b = re.compile("[" + cls + re.escape("{}") + "]")


_C_LC = ("//",)
_C_BC = ("/*", "*/")


def _cfgs() -> dict[str, _Cfg]:
    c: dict[str, _Cfg] = {}
    cfamily = dict(lc=_C_LC, bc=_C_BC)
    c["c"] = _Cfg(**cfamily, sq="char")
    c["cpp"] = _Cfg(**cfamily, sq="char", cpp=True)
    c["cs"] = _Cfg(**cfamily, sq="char", cs=True, triple="raw")
    c["java"] = _Cfg(**cfamily, sq="char", triple="esc")
    c["go"] = _Cfg(**cfamily, sq="char", bt="raw", go=True)
    c["rust"] = _Cfg(**cfamily, sq="char", rust=True, nest=True)
    c["kotlin"] = _Cfg(**cfamily, sq="char", triple="raw", bt="skip", nest=True)
    c["swift"] = _Cfg(**cfamily, sq="none", triple="esc", nest=True)
    c["scala"] = _Cfg(**cfamily, sq="char", triple="raw", nest=True)
    c["groovy"] = _Cfg(**cfamily, sq="esc1", triple="esc", triple_q="\"'")
    c["dart"] = _Cfg(**cfamily, sq="esc1", triple="esc", triple_q="\"'")
    c["js"] = _Cfg(**cfamily, sq="esc1", bt="tpl", js=True)
    c["ts"] = c["js"]
    c["php"] = _Cfg(lc=("//", "#"), bc=_C_BC, sq="escM", dq="escM", bt="escM", heredoc="php", php=True)
    c["python"] = _Cfg(lc=("#",), sq="esc1", triple="esc", triple_q="\"'", prefix=True)
    c["ruby"] = _Cfg(lc=("#",), sq="escM", dq="escM", bt="escM", heredoc="ruby", ruby=True, interp=True)
    c["perl"] = _Cfg(lc=("#",), sq="escM", dq="escM", heredoc="ruby")
    c["r"] = _Cfg(lc=("#",), sq="esc1", dq="esc1")
    c["shell"] = _Cfg(lc=("#",), sq="rawM", dq="escM", heredoc="sh", shell=True, hyphen=True)
    c["hcl"] = _Cfg(lc=("#", "//"), bc=_C_BC, dq="esc1", heredoc="ruby", hyphen=True)
    c["sql"] = _Cfg(lc=("--",), bc=_C_BC, sq="sql", dq="sql", bt="skip", sql=True)
    c["lua"] = _Cfg(lc=("--",), bc=("--[[", "]]"), sq="esc1", dq="esc1", lua=True)
    c["css"] = _Cfg(bc=_C_BC, sq="esc1", dq="esc1", css=True, hyphen=True)
    c["scss"] = _Cfg(lc=_C_LC, bc=_C_BC, sq="esc1", dq="esc1", css=True, hyphen=True)
    c["powershell"] = _Cfg(lc=("#",), bc=("<#", "#>"), sq="sql", dq="ps", heredoc="ps")
    return c


_CFG = _cfgs()


@lru_cache(maxsize=None)
def _re_esc(q: str, multi: bool) -> re.Pattern:
    qe = re.escape(q)
    if multi:
        return re.compile(rf"(?:[^{qe}\\]+|\\[\s\S])*")
    return re.compile(rf"(?:[^{qe}\\\r\n]+|\\(?:\r\n|[\s\S]))*")


@lru_cache(maxsize=None)
def _re_triple(q: str, mode: str) -> re.Pattern:
    qe = re.escape(q)
    if mode == "raw":
        return re.compile(rf"(?:[^{qe}]+|{qe}{{1,2}}(?!{qe}))*")
    return re.compile(rf"(?:[^{qe}\\]+|\\[\s\S]|{qe}{{1,2}}(?!{qe}))*")


_RE_SQLQ = {"'": re.compile(r"(?:[^']+|'')*"), '"': re.compile(r'(?:[^"]+|"")*')}
_RE_PSDQ = re.compile(r'(?:[^"`]+|`[\s\S]|"")*')
_RE_TPL = re.compile(r"(?:[^`\\$]+|\\[\s\S]|\$(?!\{))*")
_RE_RBDQ = re.compile(r'(?:[^"\\#]+|\\[\s\S]|#(?!\{))*')
_RE_RBBT = re.compile(r"(?:[^`\\#]+|\\[\s\S]|#(?!\{))*")
_RE_RAWBT = re.compile(r"[^`]*")
_RE_RAWSQ = re.compile(r"[^']*")
_RE_CS_VERB = re.compile(r'(?:[^"]+|"")*')
_RE_CPP_DELIM = re.compile(r'([^()\\\s"]{0,16})\(')
_HD_SH = re.compile(r"<<(-?)[ \t]*(?:(['\"])([^'\"\r\n]+)\2|\\?([A-Za-z_]\w*))")
_HD_RB = re.compile(r"<<([~-]?)(?:(['\"`])([^'\"`\r\n]+)\2|([A-Za-z_]\w*))")
_HD_PHP = re.compile(r"<<<[ \t]*(?:([\"'])(\w+)\1|(\w+))")
_PS_HERE = re.compile(r"@([\"'])[ \t]*\r?\n")
_PCT = re.compile(r"%([qQwWiIsr]?)([^\w\s])")
_DOLLAR = re.compile(r"\$[A-Za-z_]*\$")
_LUA_LONG = re.compile(r"\[(=*)\[")
_SH_VAL = re.compile(r"[^\s;&|<>()\"'`]+")
_PCT_CLOSE = {"(": ")", "[": "]", "{": "}", "<": ">"}
_JS_KW = {"return", "typeof", "case", "in", "of", "else", "do", "void", "yield", "await", "delete", "throw",
          "new", "instanceof"}


class _Scanner:
    def __init__(self, text: str, cfg: _Cfg, out: list, lo: int = 0):
        self.text = text
        self.cfg = cfg
        self.out = out
        self.lo = lo
        self.pending: list[tuple] = []
        self.missing: set[str] = set()   # heredoc terminators known to be absent (avoids quadratic rescans)
        self.depth = 0
        self.assign = cfg.shell

    # ---- helpers
    def ident(self, ls: int) -> str:
        return ident_before(self.text, ls, self.lo, self.cfg.hyphen, self.cfg.go)

    def lit(self, ls: int, cs: int, ce: int, quote: str, raw: bool, group: str = "") -> None:
        if ce > cs:
            ident = self.ident(ls)
            if not ident and quote and self.text.startswith(quote, ce):
                ident = _wrapped_name(self.text, ls, ce + len(quote), self.lo, self.cfg.hyphen, self.cfg.go)
            _emit_lit(self.out, self.text, cs, ce, ident, quote, raw, pairs=True, group=group)

    # ---- main loop
    def run(self, i: int, hi: int, until_brace: bool = False) -> int:
        text, cfg = self.text, self.cfg
        special = cfg.special_b if until_brace else cfg.special
        depth = 0
        while i < hi:
            m = special.search(text, i, hi)
            if m is None:
                return hi
            i = m.start()
            c = text[i]
            if c == "\n":
                i = self.read_heredocs(i + 1, hi) if self.pending else i + 1
                continue
            if until_brace and (c == "{" or c == "}"):
                if c == "{":
                    depth += 1
                elif depth == 0:
                    return i
                else:
                    depth -= 1
                i += 1
                continue
            if c in cfg.cfirst:
                j = self.comment(i, hi)
                if j:
                    i = j
                    continue
            if c == '"':
                i = self.dq(i, hi)
            elif c == "'":
                i = self.sq(i, hi)
            elif c == "`":
                i = self.bt(i, hi)
            elif c == "<":
                i = self.heredoc_start(i, hi)
            elif c == "@":
                i = self.ps_here(i, hi)
            elif c == "%":
                i = self.ruby_pct(i, hi)
            elif c == "/":
                i = self.js_regex(i, hi)
            elif c == "=":
                i = self.equals(i, hi)
            elif c == "[":
                i = self.lua_long(i, hi)
            elif c == "$":
                i = self.dollar_quote(i, hi)
            else:
                i += 1
        return hi

    # ---- comments
    def comment(self, i: int, hi: int) -> int:
        text, cfg, out = self.text, self.cfg, self.out
        if cfg.bc and text.startswith(cfg.bc[0], i, hi):
            op, cl = cfg.bc
            j = i + len(op)
            if cfg.nest:
                level, k = 1, j
                while k < hi and level:
                    a = text.find(op, k, hi)
                    b = text.find(cl, k, hi)
                    if b < 0:
                        k = hi
                        break
                    if 0 <= a < b:
                        level += 1
                        k = a + len(op)
                    else:
                        level -= 1
                        k = b + len(cl)
                end_body = k - len(cl) if level == 0 else hi
                nxt = k
            else:
                b = text.find(cl, j, hi)
                end_body = b if b >= 0 else hi
                nxt = b + len(cl) if b >= 0 else hi
            _emit_comment(out, text, j, end_body)
            return max(nxt, i + 1)
        for mk in cfg.lc:
            if not text.startswith(mk, i, hi):
                continue
            if mk == "#":
                if cfg.php and text.startswith("#[", i, hi):
                    return 0
                if cfg.shell and i > self.lo and text[i - 1] not in " \t\r\n;&|(":
                    return 0
            elif mk == "//" and cfg.css and i > self.lo and text[i - 1] == ":":
                return 0
            m = _EOL.search(text, i, hi)
            j = m.start() if m else hi
            _line_comment(out, text, i + len(mk), j, mk)
            return max(j, i + 1)
        return 0

    # ---- strings
    def py_prefix(self, i: int) -> tuple[int, bool]:
        text = self.text
        k = 0
        while k < 2 and i - k - 1 >= self.lo and text[i - k - 1] in "rRbBuUfF":
            k += 1
        while k and i - k - 1 >= self.lo and (text[i - k - 1].isalnum() or text[i - k - 1] == "_"):
            k = 0
        raw = k > 0 and "r" in text[i - k:i].lower()
        return i - k, raw

    def esc_string(self, i: int, hi: int, q: str, multi: bool, ls: int, raw: bool = False) -> int:
        text = self.text
        m = _re_esc(q, multi).match(text, i + 1, hi)
        e = m.end()
        closed = e < hi and text[e] == q
        if not closed and multi:
            return i + 1
        self.lit(ls, i + 1, e, q, raw)
        return e + 1 if closed else e

    def triple(self, i: int, hi: int, q: str, ls: int, raw: bool) -> int:
        text, cfg = self.text, self.cfg
        s = i + 3
        m = _re_triple(q, "raw" if cfg.triple == "raw" else "esc").match(text, s, hi)
        e = m.end()
        closed = text.startswith(q * 3, e, hi)
        self.lit(ls, s, e, q * 3, raw or cfg.triple == "raw")
        return e + 3 if closed else e

    def interp_string(self, i: int, hi: int, q: str, rx: re.Pattern, ls: int) -> int:
        """String with `#{...}` interpolation (ruby): content segments are tokens, code in braces is skipped."""
        text = self.text
        s = i + 1
        group = f"i{i}"
        ident = self.ident(ls)
        first = True
        while True:
            m = rx.match(text, s, hi)
            e = m.end()
            if e >= hi:
                return i + 1 if first else hi
            if text[e] == q:
                _emit_lit(self.out, text, s, e, ident, q, False, pairs=True, group="" if first else group)
                return e + 1
            # `#{`
            _emit_lit(self.out, text, s, e, ident, q, False, pairs=True, group=group)
            k, level = e + 2, 1
            while k < hi and level:
                ch = text[k]
                if ch == "{":
                    level += 1
                elif ch == "}":
                    level -= 1
                k += 1
            s = k
            first = False
            if k >= hi:
                return hi

    def dq(self, i: int, hi: int) -> int:
        text, cfg = self.text, self.cfg
        ls, raw = i, False
        if cfg.prefix:
            ls, raw = self.py_prefix(i)
        if cfg.triple and '"' in cfg.triple_q and text.startswith('"""', i, hi):
            return self.triple(i, hi, '"', ls, raw)
        if cfg.rust:
            j = self.rust_raw(i, hi)
            if j:
                return j
        if cfg.cpp and i > self.lo and text[i - 1] == "R":
            j = self.cpp_raw(i, hi)
            if j:
                return j
        if cfg.cs and i > self.lo and text[i - 1] in "@$":
            k = i - 1
            while k > self.lo and text[k - 1] in "@$":
                k -= 1
            if "@" in text[k:i]:
                m = _RE_CS_VERB.match(text, i + 1, hi)
                e = m.end()
                self.lit(k, i + 1, e, '"', True)
                return e + 1 if e < hi else hi
        mode = cfg.dq
        if mode == "sql":
            m = _RE_SQLQ['"'].match(text, i + 1, hi)
            e = m.end()
            if e >= hi:
                return i + 1
            self.lit(ls, i + 1, e, '"', False)
            return e + 1
        if mode == "ps":
            m = _RE_PSDQ.match(text, i + 1, hi)
            e = m.end()
            if e >= hi or text[e] != '"':
                return i + 1
            self.lit(ls, i + 1, e, '"', False)
            return e + 1
        if cfg.interp:
            return self.interp_string(i, hi, '"', _RE_RBDQ, ls)
        return self.esc_string(i, hi, '"', mode == "escM", ls, raw)

    def sq(self, i: int, hi: int) -> int:
        text, cfg = self.text, self.cfg
        mode = cfg.sq
        if mode == "char":
            if i + 1 < hi and text[i + 1] == "\\":
                j = text.find("'", i + 3, min(hi, i + 14))
                return j + 1 if j >= 0 else i + 1
            if i + 2 < hi and text[i + 2] == "'":
                return i + 3
            return i + 1
        ls, raw = i, False
        if cfg.prefix:
            ls, raw = self.py_prefix(i)
            if cfg.triple and "'" in cfg.triple_q and text.startswith("'''", i, hi):
                return self.triple(i, hi, "'", ls, raw)
        elif cfg.triple and "'" in cfg.triple_q and text.startswith("'''", i, hi):
            return self.triple(i, hi, "'", ls, raw)
        if mode == "sql":
            m = _RE_SQLQ["'"].match(text, i + 1, hi)
            e = m.end()
            if e >= hi:
                return i + 1
            self.lit(ls, i + 1, e, "'", False)
            return e + 1
        if mode == "rawM":
            if cfg.shell and i > self.lo and text[i - 1] == "$":
                return self.esc_string(i, hi, "'", True, i - 1, False)
            m = _RE_RAWSQ.match(text, i + 1, hi)
            e = m.end()
            if e >= hi:
                return i + 1
            self.lit(ls, i + 1, e, "'", True)
            return e + 1
        return self.esc_string(i, hi, "'", mode == "escM", ls, raw)

    def bt(self, i: int, hi: int) -> int:
        text, cfg = self.text, self.cfg
        mode = cfg.bt
        if mode == "raw":
            m = _RE_RAWBT.match(text, i + 1, hi)
            e = m.end()
            if e >= hi:
                return i + 1
            self.lit(i, i + 1, e, "`", True)
            return e + 1
        if mode == "skip":
            m = _RE_RAWBT.match(text, i + 1, hi)
            e = m.end()
            return e + 1 if e < hi else i + 1
        if mode == "escM":
            if cfg.interp:
                return self.interp_string(i, hi, "`", _RE_RBBT, i)
            return self.esc_string(i, hi, "`", True, i)
        if mode == "tpl":
            return self.template(i, hi)
        return i + 1

    def template(self, i: int, hi: int) -> int:
        text = self.text
        s = i + 1
        group = f"t{i}"
        ident = self.ident(i)
        while True:
            m = _RE_TPL.match(text, s, hi)
            e = m.end()
            if e >= hi:
                _emit_lit(self.out, text, s, e, ident, "`", False, pairs=True)
                return hi
            interp = text[e] == "$"
            g = group if (interp or s != i + 1) else ""
            _emit_lit(self.out, text, s, e, ident, "`", False, pairs=True, group=g)
            if not interp:
                return e + 1
            if self.depth >= 12:
                return hi
            self.depth += 1
            try:
                j = self.run(e + 2, hi, until_brace=True)
            finally:
                self.depth -= 1
            s = j + 1
            if j >= hi:
                return hi

    def rust_raw(self, i: int, hi: int) -> int:
        text = self.text
        k = i
        while k > self.lo and text[k - 1] == "#":
            k -= 1
        if k <= self.lo or text[k - 1] != "r":
            return 0
        p = k - 1
        if p > self.lo and text[p - 1] in "bc":
            p -= 1
        if p > self.lo and (text[p - 1].isalnum() or text[p - 1] == "_"):
            return 0
        hashes = text[k:i]
        end = text.find('"' + hashes, i + 1, hi)
        if end < 0:
            return 0
        self.lit(p, i + 1, end, '"', True)
        return end + 1 + len(hashes)

    def cpp_raw(self, i: int, hi: int) -> int:
        text = self.text
        m = _RE_CPP_DELIM.match(text, i + 1, hi)
        if not m:
            return 0
        close = ")" + m.group(1) + '"'
        end = text.find(close, m.end(), hi)
        if end < 0:
            return 0
        self.lit(i - 1, m.end(), end, '"', True)
        return end + len(close)

    # ---- heredocs
    def heredoc_start(self, i: int, hi: int) -> int:
        text, cfg = self.text, self.cfg
        kind = cfg.heredoc
        if kind in ("sh", "ruby"):
            if i > self.lo and text[i - 1] == "<":
                return i + 1
            if not text.startswith("<<", i, hi) or (i + 2 < hi and text[i + 2] == "<"):
                return i + 1
            if kind == "sh":
                m = _HD_SH.match(text, i, hi)
                if not m:
                    return i + 1
                term = m.group(3) or m.group(4)
                mode = "strip" if m.group(1) else "exact"
                raw = bool(m.group(2)) or text[i + 2:i + 3] == "\\"
            else:
                m = _HD_RB.match(text, i, hi)
                if not m:
                    return i + 1
                term = m.group(3) or m.group(4)
                quoted = bool(m.group(2))
                if not (m.group(1) or quoted) and not (term[0].isupper() or term[0] == "_"):
                    return i + 1
                mode = "strip" if m.group(1) else "exact"
                raw = m.group(2) == "'"
        else:  # php
            m = _HD_PHP.match(text, i, hi)
            if not m:
                return i + 1
            term = m.group(2) or m.group(3)
            mode = "php"
            raw = m.group(1) == "'"
        if term not in self.missing:
            self.pending.append((term, mode, raw, self.ident(i)))
        return m.end()

    def ps_here(self, i: int, hi: int) -> int:
        m = _PS_HERE.match(self.text, i, hi)
        if not m:
            return i + 1
        q = m.group(1)
        self.pending.append((q + "@", "ps", q == "'", self.ident(i)))
        return i + 2

    def read_heredocs(self, i: int, hi: int) -> int:
        text = self.text
        for term, mode, raw, ident in self.pending:
            pos = i
            found = False
            body_end = end_pos = pos
            while pos < hi:
                le = text.find("\n", pos, hi)
                nxt = le + 1 if le >= 0 else hi
                if le < 0:
                    le = hi
                line = text[pos:le].rstrip("\r")
                if mode == "exact":
                    ok = line == term
                elif mode == "strip":
                    ok = line.strip(" \t") == term
                elif mode == "php":
                    chk = line.lstrip(" \t")
                    ok = chk.startswith(term) and (len(chk) == len(term) or not (chk[len(term)].isalnum()
                                                                                 or chk[len(term)] == "_"))
                else:
                    ok = line.startswith(term)
                if ok:
                    body_end, end_pos, found = pos, nxt, True
                    break
                pos = nxt
            if found:
                _emit_lit(self.out, text, i, body_end, ident, "", raw, pairs=True)
                i = end_pos
            else:
                self.missing.add(term)
        self.pending = []
        return i

    # ---- misc dialect features
    def ruby_pct(self, i: int, hi: int) -> int:
        cfg, text = self.cfg, self.text
        if not cfg.ruby:
            return i + 1
        p = i - 1
        while p >= self.lo and text[p] in " \t":
            p -= 1
        if p >= self.lo and text[p] not in "=(,[{|&!;:\n\r>?":
            return i + 1
        m = _PCT.match(text, i, hi)
        if not m:
            return i + 1
        typ, d = m.group(1), m.group(2)
        if not typ and d not in "([{<|!/^":
            return i + 1
        close = _PCT_CLOSE.get(d, d)
        k, level = m.end(), 1
        while k < hi:
            ch = text[k]
            if ch == "\\":
                k += 2
                continue
            if ch == close:
                level -= 1
                if level == 0:
                    break
            elif ch == d and close != d:
                level += 1
            k += 1
        if k >= hi:
            return i + 1
        if typ != "r":
            self.lit(i, m.end(), k, "", typ in ("q", "w", "i", "s"))
        return k + 1

    def js_regex(self, i: int, hi: int) -> int:
        cfg, text = self.cfg, self.text
        if cfg.js and i + 1 < hi and text[i + 1] not in "/*":
            k = i - 1
            while k >= self.lo and text[k] in " \t":
                k -= 1
            if k >= self.lo and text[k] not in "(,=:[!&|?{};+-*%<>~^\n\r":
                e = k
                while k >= self.lo and text[k].isalpha():
                    k -= 1
                if text[k + 1:e + 1] not in _JS_KW:
                    return i + 1
            j, incls = i + 1, False
            while j < hi:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch in "\r\n":
                    return i + 1
                if incls:
                    if ch == "]":
                        incls = False
                elif ch == "[":
                    incls = True
                elif ch == "/":
                    j += 1
                    while j < hi and text[j].isalpha():
                        j += 1
                    return j
                j += 1
            return i + 1
        return i + 1

    def equals(self, i: int, hi: int) -> int:
        cfg, text = self.cfg, self.text
        if cfg.ruby and (i == self.lo or text[i - 1] == "\n") and text.startswith("=begin", i, hi):
            b = text.find("\n=end", i, hi)
            end_body = b if b >= 0 else hi
            nl = text.find("\n", i, hi)
            if nl >= 0 and nl < end_body:
                _emit_comment(self.out, text, nl + 1, end_body)
            if b < 0:
                return hi
            e2 = text.find("\n", b + 1, hi)
            return e2 + 1 if e2 >= 0 else hi
        if cfg.shell and self.assign:
            return self.shell_assign(i, hi)
        return i + 1

    def shell_assign(self, i: int, hi: int) -> int:
        text = self.text
        if i + 1 >= hi or i == self.lo:
            return i + 1
        if text[i + 1] in " \t\r\n\"'`$(;&|<>=":
            return i + 1
        j = i - 1
        while j >= self.lo and (text[j].isalnum() or text[j] in "_-."):
            j -= 1
        name = text[j + 1:i]
        if not name or not (name[0].isalpha() or name[0] in "_-"):
            return i + 1
        if j >= self.lo and text[j] not in " \t\r\n;&|({":
            return i + 1
        m = _SH_VAL.match(text, i + 1, hi)
        if not m:
            return i + 1
        self.out.append(Token(m.start(), m.end(), "config_value", name.lstrip("-"), "", "", False))
        return m.end()

    def dollar_quote(self, i: int, hi: int) -> int:
        """Postgres $tag$ ... $tag$ string."""
        text = self.text
        m = _DOLLAR.match(text, i, hi)
        if not m:
            return i + 1
        end = text.find(m.group(), m.end(), hi)
        if end < 0:
            return i + 1
        _emit_lit(self.out, text, m.end(), end, self.ident(i), m.group(), True, pairs=True)
        return end + len(m.group())

    def lua_long(self, i: int, hi: int) -> int:
        if not self.cfg.lua:
            return i + 1
        m = _LUA_LONG.match(self.text, i, hi)
        if not m:
            return i + 1
        close = "]" + m.group(1) + "]"
        end = self.text.find(close, m.end(), hi)
        if end < 0:
            return i + 1
        self.lit(i, m.end(), end, "", True)
        return end + len(close)


def lex_code(fi: FileInfo, cfg: _Cfg) -> list[Token]:
    out: list[Token] = []
    sc = _Scanner(fi.text, cfg, out)
    sc.run(0, len(fi.text))
    return out


# ---------------------------------------------------------------------------------------------
# generic lexer (unknown formats, fenced code, heredoc-ish regions)
# ---------------------------------------------------------------------------------------------
_GEN = re.compile(
    r'(?P<dq>"(?:[^"\\\r\n]++|\\.)*+")'
    r"|(?P<sq>(?<!\w)'(?:[^'\\\r\n]++|\\.)*+'(?!\w))"
    r"|(?P<bt>`[^`\r\n]*`)"
    r"|(?P<cm>(?<!\S)#[^\r\n]*|(?<![:/\w])//[^\r\n]*|(?<!\S)--(?=\s|$)[^\r\n]*)"
)
_GPAIR = re.compile(r"(?<![\w.\-/])([A-Za-z_][\w.\-]*)[ \t]*(=(?!=)|:(?=[ \t]|$))[ \t]*")


def _gen_pairs(text: str, a: int, b: int, out: list) -> None:
    if b - a < 3:
        return
    if _has_break(text, a, b):
        for lm in _NL_PIECE.finditer(text, a, b):
            _gen_pairs(text, lm.start(), lm.end(), out)
        return
    for m in _GPAIR.finditer(text, a, b):
        vs = m.end()
        if vs >= b:
            continue
        if m.group(2) == "=":
            ve = vs
            while ve < b and text[ve] not in " \t":
                ve += 1
            while ve > vs and text[ve - 1] in ",;":
                ve -= 1
        else:
            ve = b
            ci = text.find(" #", vs, b)
            if ci >= 0:
                ve = ci
            while ve > vs and text[ve - 1] in " \t":
                ve -= 1
        if ve > vs:
            out.append(Token(vs, ve, "config_value", m.group(1), "", "", False))


def lex_generic(text: str, lo: int, hi: int, out: list) -> None:
    pos = lo
    for m in _GEN.finditer(text, lo, hi):
        if m.start() > pos:
            _gen_pairs(text, pos, m.start(), out)
        pos = m.end()
        kind = m.lastgroup
        s, e = m.start(), m.end()
        if kind == "cm":
            mk = text[s]
            _line_comment(out, text, s + (2 if text.startswith(("//", "--"), s) else 1), e,
                          "//" if mk == "/" else mk)
        elif e - s >= 3:
            ident = ident_before(text, s, lo, hyphen=True)
            out.append(Token(s + 1, e - 1, "string_literal", ident, "", text[s], False))
    if pos < hi:
        _gen_pairs(text, pos, hi, out)


# ---------------------------------------------------------------------------------------------
# prose
# ---------------------------------------------------------------------------------------------
def lex_prose(text: str, out: list, markdown: bool = True) -> None:
    fence = ""
    for m in _NL_PIECE.finditer(text):
        s, e = m.start(), m.end()
        while s < e and text[s] in " \t\f\v":
            s += 1
        while e > s and text[e - 1] in " \t\f\v":
            e -= 1
        if e <= s:
            continue
        out.append(Token(s, e, "prose"))
        if markdown:
            if text.startswith("```", s) or text.startswith("~~~", s):
                if not fence:
                    fence = text[s:s + 3]
                elif text.startswith(fence, s):
                    fence = ""
                continue
            if fence:
                lex_generic(text, s, e, out)


# ---------------------------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------------------------
_JSON_TOK = re.compile(r'"(?:[^"\\\r\n]+|\\.)*"?|//[^\r\n]*|/\*|[{}\[\],:]|[^\s"{}\[\],:/]+|/')


NEST_MAX = 16384          # longest decoded JSON text recognised inside a string / config scalar
_NEST_DEPTH = 2


def _join_kp(outer: str, inner: str) -> str:
    if not inner:
        return outer
    if not outer:
        return inner
    return outer + inner if inner[0] == "[" else outer + "." + inner


def _nest_tokens(text: str, s: int, e: int, ident: str, kp: str, esc: bool, depth: int = 0,
                 role: str = "") -> list[Token] | None:
    """Tokens of a single-line JSON object/array stored as the string content ``text[s:e]`` (quotes excluded).

    ``esc`` = the content is a backslash-escaped string (YAML / env double quotes, a JSON string): only the escapes
    ``\\"``, ``\\\\`` and ``\\/`` are decoded (anything else -> None) and every child offset is mapped back through
    the decoded-to-source table, so a child token never starts or ends inside an escape sequence.
    Returns None unless the decoded text is valid JSON (object or array). The caller emits its own token for the whole
    string as well, followed by these child tokens (nested inside it, one per leaf, with the leaf's own key)."""
    try:
        if depth >= _NEST_DEPTH or e - s < 2 or e - s > 2 * NEST_MAX:
            return None
        a, b = text[s], text[e - 1]
        if not ((a == "{" and b == "}") or (a == "[" and b == "]")):
            return None
        pos = wid = None
        if esc and text.find("\\", s, e) >= 0:
            chars: list[str] = []
            pos, wid = [], []
            i = s
            while i < e:
                c = text[i]
                if c == "\\":
                    if i + 1 >= e or text[i + 1] not in '"\\/':
                        return None
                    chars.append(text[i + 1])
                    pos.append(i)
                    wid.append(2)
                    i += 2
                else:
                    chars.append(c)
                    pos.append(i)
                    wid.append(1)
                    i += 1
            dec = "".join(chars)
        else:
            dec = text[s:e]
        if len(dec) > NEST_MAX or "\n" in dec or "\r" in dec:
            return None
        v = json.loads(dec)
        if not isinstance(v, (dict, list)):
            return None
        kids = _lex_json_text(dec, depth + 1)
        out: list[Token] = []
        for t in kids:
            if t.role == "comment":
                continue
            if pos is None:
                ss, se = s + t.start, s + t.end
            else:
                ss, se = pos[t.start], pos[t.end - 1] + wid[t.end - 1]
            out.append(Token(ss, se, role or t.role, t.identifier or ident, _join_kp(kp, t.key_path), t.quote, t.raw, t.group))
        return out or None
    except Exception:  # noqa: BLE001 - malformed input keeps the caller's own token
        return None


def lex_json(fi: FileInfo) -> list[Token]:
    return _lex_json_text(fi.text, 0)


def _lex_json_text(text: str, depth: int) -> list[Token]:
    out: list[Token] = []
    stack: list[list] = []   # ['o', key|None, state] | ['a', idx]
    search = _JSON_TOK.search
    pos = 0
    n = len(text)
    while pos < n:
        m = search(text, pos)
        if m is None:
            break
        s, e = m.start(), m.end()
        pos = e
        c = text[s]
        if c == '"':
            top = stack[-1] if stack else None
            body_e = e - 1 if (e - s >= 2 and text[e - 1] == '"') else e
            if top is not None and top[0] == "o" and top[2] == "k":
                top[1] = text[s + 1:body_e]
                top[2] = "c"
                continue
            if body_e > s + 1:
                nt = None
                if text[s + 1] in "{[" and text[body_e - 1] in "}]" and depth < _NEST_DEPTH:
                    nt = _nest_tokens(text, s + 1, body_e, _json_ident(stack), _json_path(stack), True, depth)
                out.append(Token(s + 1, body_e, "string_literal", _json_ident(stack), _json_path(stack), '"', False))
                if nt is not None:      # the whole string stays a token (it may be the secret); leaves are nested in it
                    out.extend(nt)
            if top is not None and top[0] == "o":
                top[2] = "n"
            continue
        if c == "{":
            stack.append(["o", None, "k"])
        elif c == "[":
            stack.append(["a", 0])
        elif c == "}" or c == "]":
            if stack:
                stack.pop()
            if stack and stack[-1][0] == "o":
                stack[-1][2] = "n"
        elif c == ",":
            if stack:
                top = stack[-1]
                if top[0] == "a":
                    top[1] += 1
                else:
                    top[1], top[2] = None, "k"
        elif c == ":":
            if stack and stack[-1][0] == "o":
                stack[-1][2] = "v"
        elif c == "/":
            if e - s == 1:
                continue
            if text.startswith("//", s):
                _line_comment(out, text, s + 2, e, "//")
            else:   # '/*'
                b = text.find("*/", e)
                end_body = b if b >= 0 else n
                _emit_comment(out, text, e, end_body)
                pos = b + 2 if b >= 0 else n
        else:
            if e - s >= 4 and text[s:e] not in ("true", "false", "null"):
                out.append(Token(s, e, "config_value", _json_ident(stack), _json_path(stack), "", False))
            if stack and stack[-1][0] == "o":
                stack[-1][2] = "n"
    return out


def _json_ident(stack: list) -> str:
    for fr in reversed(stack):
        if fr[0] == "o" and fr[1] is not None:
            return fr[1]
    return ""


def _json_path(stack: list) -> str:
    parts: list[str] = []
    for fr in stack:
        if fr[0] == "o":
            if fr[1] is not None:
                parts.append(("." if parts else "") + fr[1])
        else:
            parts.append(f"[{fr[1]}]")
    return "".join(parts)


# ---------------------------------------------------------------------------------------------
# YAML
# ---------------------------------------------------------------------------------------------
_COLON = re.compile(r":(?=[ \t]|$)")
_YDQ = re.compile(r'(?:[^"\\]|\\.)*')
_YSQ = re.compile(r"(?:[^']|'')*")
_BLOCK_HDR = re.compile(r"[|>][+-]?\d?[+-]?[ \t]*(?:#.*)?$")
_FLOW_TOK = re.compile(r'''[ \t]+|"(?:[^"\\]|\\.)*"?|'(?:[^']|'')*'?|[\[\]{},]|#[^\r\n]*|[^\s,\[\]{}"'#][^,\[\]{}]*''')
_Y_NOKEY = frozenset("[{|>*&!%@`#")


def _ypath(stack: list) -> str:
    parts: list[str] = []
    for ent in stack:
        if ent[1] == "k":
            parts.append(("." if parts else "") + ent[2])
        else:
            parts.append(f"[{ent[3]}]")
    return "".join(parts)


def _yident(stack: list) -> str:
    for ent in reversed(stack):
        if ent[1] == "k":
            return ent[2]
    return ""


def _find_ykey(text: str, s: int, le: int):
    """-> (key_start, key_end, value_start) or None."""
    c = text[s]
    if c == '"' or c == "'":
        if c == '"':
            m = _YDQ.match(text, s + 1, le)
        else:
            m = _YSQ.match(text, s + 1, le)
        k = m.end()
        if k >= le or text[k] != c:
            return None
        p = k + 1
        while p < le and text[p] in " \t":
            p += 1
        if p < le and text[p] == ":" and (p + 1 >= le or text[p + 1] in " \t"):
            return s + 1, k, p + 1
        return None
    if c in _Y_NOKEY or (c == "-" and (s + 1 >= le or text[s + 1] in " \t")) or c == "?":
        return None
    m = _COLON.search(text, s, le)
    if m is None:
        return None
    ke = m.start()
    seg = text[s:ke]
    if " #" in seg or "\t#" in seg:
        return None
    ke2 = ke
    while ke2 > s and text[ke2 - 1] in " \t":
        ke2 -= 1
    if ke2 <= s:
        return None
    return s, ke2, m.end()


def lex_yaml(fi: FileInfo) -> list[Token]:
    text = fi.text
    out: list[Token] = []
    stack: list[list] = []     # [indent, 'k'|'s', name, idx]
    block = None               # (key_indent, ident, kp, group)
    openq = None               # (quote, ident, kp, group)
    cont = None                # [indent, ident, kp, first_token|None, group]

    def rstrip_end(a: int, b: int) -> int:
        while b > a and text[b - 1] in " \t":
            b -= 1
        return b

    def trail_comment(a: int, le: int) -> None:
        while a < le and text[a] in " \t":
            a += 1
        if a < le and text[a] == "#":
            _line_comment(out, text, a + 1, rstrip_end(a, le), "#")

    def quoted(vs: int, le: int, ident: str, kp: str) -> None:
        nonlocal openq
        q = text[vs]
        m = (_YDQ if q == '"' else _YSQ).match(text, vs + 1, le)
        k = m.end()
        if k < le and text[k] == q:
            if k > vs + 1:
                nt = None
                if text[vs + 1] in "{[" and text[k - 1] in "}]" and not (q == "'" and text.find("''", vs + 1, k) >= 0):
                    nt = _nest_tokens(text, vs + 1, k, ident, kp, q == '"', role="config_value")
                out.append(Token(vs + 1, k, "config_value", ident, kp, q, q == "'"))
                if nt is not None:
                    out.extend(nt)
            trail_comment(k + 1, le)
            return
        e = rstrip_end(vs + 1, le)
        grp = f"q{vs}"
        if e > vs + 1:
            out.append(Token(vs + 1, e, "config_value", ident, kp, q, q == "'", grp))
        openq = (q, ident, kp, grp)

    def flow(vs: int, le: int, ident0: str, kp0: str) -> None:
        frames: list[list] = []   # ['m', key, expect_key] | ['l', idx]
        pos = vs

        def cur() -> tuple[str, str]:
            ident, kp = ident0, kp0
            for fr in frames:
                if fr[0] == "m":
                    if fr[1] is not None:
                        ident = fr[1]
                        kp += ("." if kp else "") + fr[1]
                else:
                    kp += f"[{fr[1]}]"
            return ident, kp

        while pos < le:
            m = _FLOW_TOK.match(text, pos, le)
            if m is None:
                pos += 1
                continue
            s, e = m.start(), m.end()
            pos = e
            c = text[s]
            if c in " \t":
                continue
            if c == "#":
                break
            if c == "{":
                frames.append(["m", None, True])
            elif c == "[":
                frames.append(["l", 0])
            elif c == "}" or c == "]":
                if frames:
                    frames.pop()
            elif c == ",":
                if frames:
                    fr = frames[-1]
                    if fr[0] == "m":
                        fr[1], fr[2] = None, True
                    else:
                        fr[1] += 1
            elif c == '"' or c == "'":
                closed = e - s >= 2 and text[e - 1] == c
                body_e = e - 1 if closed else e
                top = frames[-1] if frames else None
                p = e
                while p < le and text[p] in " \t":
                    p += 1
                if top is not None and top[0] == "m" and top[2] and p < le and text[p] == ":":
                    top[1], top[2] = text[s + 1:body_e], False
                    pos = p + 1
                    continue
                if body_e > s + 1:
                    ident, kp = cur()
                    out.append(Token(s + 1, body_e, "config_value", ident, kp, c, c == "'"))
            else:
                top = frames[-1] if frames else None
                te = rstrip_end(s, e)
                if top is not None and top[0] == "m" and top[2]:
                    cm = _COLON.search(text, s, te)
                    if cm is not None:
                        top[1], top[2] = text[s:rstrip_end(s, cm.start())], False
                        vs2 = cm.end()
                        while vs2 < te and text[vs2] in " \t":
                            vs2 += 1
                        if vs2 < te and text[vs2] != "*":
                            ident, kp = cur()
                            out.append(Token(vs2, te, "config_value", ident, kp, "", False))
                        continue
                if te > s and text[s] != "*":
                    ident, kp = cur()
                    out.append(Token(s, te, "config_value", ident, kp, "", False))

    def plain(vs: int, le: int, ident: str, kp: str):
        ve = le
        for mk in (" #", "\t#"):
            ci = text.find(mk, vs, ve)
            if ci >= 0:
                ve = ci
        if ve < le:
            trail_comment(ve, le)
        ve = rstrip_end(vs, ve)
        if ve <= vs or text[vs] == "*":
            return None
        t = Token(vs, ve, "config_value", ident, kp, "", False)
        out.append(t)
        return t

    for lm in _NL_PIECE.finditer(text):
        ls, le = lm.start(), lm.end()
        s = ls
        while s < le and text[s] in " \t":
            s += 1
        if s >= le:
            continue
        indent = s - ls
        if block is not None:
            if indent > block[0]:
                e = rstrip_end(s, le)
                out.append(Token(s, e, "config_value", block[1], block[2], "", False, block[3]))
                continue
            block = None
        if openq is not None:
            q, ident, kp, grp = openq
            m = (_YDQ if q == '"' else _YSQ).match(text, s, le)
            k = m.end()
            if k < le and text[k] == q:
                if k > s:
                    out.append(Token(s, k, "config_value", ident, kp, q, q == "'", grp))
                openq = None
            else:
                out.append(Token(s, rstrip_end(s, le), "config_value", ident, kp, q, q == "'", grp))
            continue
        if text[s] == "#":
            _line_comment(out, text, s + 1, rstrip_end(s, le), "#")
            continue
        if text.startswith("---", s) and (le - s == 3 or text[s + 3] in " \t"):
            stack.clear()
            cont = None
            rest = s + 3
            while rest < le and text[rest] in " \t":
                rest += 1
            if rest >= le:
                continue
            s = rest
            indent = s - ls
        elif text.startswith("...", s) and le - s == 3:
            stack.clear()
            continue
        if text[s] == "%" and indent == 0:
            continue
        if cont is not None:
            if indent > cont[0] and text[s] != "-" and _find_ykey(text, s, le) is None and text[s] not in "#":
                e = rstrip_end(s, le)
                ci = text.find(" #", s, e)
                if ci >= 0:
                    e = rstrip_end(s, ci)
                if cont[3] is not None and not cont[4]:
                    cont[4] = f"p{cont[3].start}"
                    cont[3].group = cont[4]
                if e > s and text[s] not in "\"'[{":
                    out.append(Token(s, e, "config_value", cont[1], cont[2], "", False, cont[4]))
                continue
            cont = None
        # sequence markers
        while s < le and text[s] == "-" and (s + 1 >= le or text[s + 1] in " \t"):
            nind = s - ls
            idx = 0
            while stack and (stack[-1][0] > nind or (stack[-1][0] == nind and stack[-1][1] == "s")):
                ent = stack.pop()
                if ent[0] == nind and ent[1] == "s":
                    idx = ent[3] + 1
            stack.append([nind, "s", "", idx])
            s += 1
            while s < le and text[s] in " \t":
                s += 1
        if s >= le:
            continue
        if text[s] == "#":
            continue
        kinfo = _find_ykey(text, s, le)
        if kinfo is not None:
            ks, ke, vs = kinfo
            kind = s - ls
            while stack and stack[-1][0] >= kind and not (stack[-1][1] == "s" and stack[-1][0] < kind):
                stack.pop()
            key = text[ks:ke]
            stack.append([kind, "k", key, 0])
            ident, kp = key, _ypath(stack)
            while vs < le and text[vs] in " \t":
                vs += 1
            while vs < le and text[vs] in "&!":
                while vs < le and text[vs] not in " \t":
                    vs += 1
                while vs < le and text[vs] in " \t":
                    vs += 1
            if vs >= le:
                cont = [kind, ident, kp, None, ""]
                continue
            c = text[vs]
            if c == "#":
                continue
            if c in "|>" and _BLOCK_HDR.match(text, vs, le):
                block = (kind, ident, kp, f"b{vs}")
                continue
            if c == '"' or c == "'":
                quoted(vs, le, ident, kp)
            elif c == "{" or c == "[":
                flow(vs, le, ident, kp)
            else:
                t = plain(vs, le, ident, kp)
                cont = [kind, ident, kp, t, ""]
            continue
        # scalar without key
        ident, kp = _yident(stack), _ypath(stack)
        c = text[s]
        while s < le and text[s] in "&!":
            while s < le and text[s] not in " \t":
                s += 1
            while s < le and text[s] in " \t":
                s += 1
        if s >= le:
            continue
        c = text[s]
        if c in "|>" and _BLOCK_HDR.match(text, s, le):
            block = (indent, ident, kp, f"b{s}")
        elif c == '"' or c == "'":
            quoted(s, le, ident, kp)
        elif c == "{" or c == "[":
            flow(s, le, ident, kp)
        else:
            plain(s, le, ident, kp)
    return out


# ---------------------------------------------------------------------------------------------
# TOML
# ---------------------------------------------------------------------------------------------
_TSEG = r"""(?:[A-Za-z0-9_\-]+|"(?:[^"\\]|\\.)*"|'[^']*')"""
_TOML_KEY = re.compile(rf"({_TSEG}(?:[ \t]*\.[ \t]*{_TSEG})*)[ \t]*=[ \t]*")
_TOML_HDR = re.compile(r"\[\[?[ \t]*([^\]\r\n]+?)[ \t]*\]\]?")
_TOML_BASIC = re.compile(r'(?:[^"\\]|\\.)*')
_TOML_BARE = re.compile(r"[^\s,\]\}\[#=\"']+")


def _toml_norm(k: str) -> str:
    k = re.sub(r"[ \t]*\.[ \t]*", ".", k.strip())
    return k.replace('"', "").replace("'", "")


def lex_toml(fi: FileInfo) -> list[Token]:
    text = fi.text
    out: list[Token] = []
    section = ""
    st: list[list] = []      # ['a', idx] | ['t', key, expect_key]
    base = ["", ""]          # ident, kp of the current top-level key
    ml = None                # (delim, ident, kp, group)

    def cur() -> tuple[str, str]:
        ident, kp = base
        for fr in st:
            if fr[0] == "t":
                if fr[1] is not None:
                    ident = fr[1].rsplit(".", 1)[-1]
                    kp += "." + fr[1]
            else:
                kp += f"[{fr[1]}]"
        return ident, kp

    def close_of(delim: str, a: int, b: int) -> int:
        k = a
        while True:
            k = text.find(delim, k, b)
            if k < 0:
                return -1
            if delim == '"""':
                bs = 0
                p = k - 1
                while p >= a and text[p] == "\\":
                    bs += 1
                    p -= 1
                if bs % 2:
                    k += 1
                    continue
            return k

    def scan(pos: int, le: int) -> None:
        nonlocal ml
        while pos < le:
            c = text[pos]
            if c in " \t":
                pos += 1
                continue
            if c == "#":
                _line_comment(out, text, pos + 1, le, "#")
                return
            if c == ",":
                if st and st[-1][0] == "a":
                    st[-1][1] += 1
                elif st:
                    st[-1][1], st[-1][2] = None, True
                pos += 1
                continue
            if c == "[":
                st.append(["a", 0])
                pos += 1
                continue
            if c == "{":
                st.append(["t", None, True])
                pos += 1
                continue
            if c == "]" or c == "}":
                if st:
                    st.pop()
                pos += 1
                continue
            top = st[-1] if st else None
            if top is not None and top[0] == "t" and top[2]:
                km = _TOML_KEY.match(text, pos, le)
                if km:
                    top[1], top[2] = _toml_norm(km.group(1)), False
                    pos = km.end()
                    continue
            if text.startswith('"""', pos) or text.startswith("'''", pos):
                d = text[pos:pos + 3]
                k = close_of(d, pos + 3, le)
                ident, kp = cur()
                if k >= 0:
                    if k > pos + 3:
                        out.append(Token(pos + 3, k, "config_value", ident, kp, d, d[0] == "'"))
                    pos = k + 3
                    continue
                grp = f"s{pos}"
                ps = pos + 3
                while ps < le and text[ps] in " \t":
                    ps += 1
                if le > ps:
                    out.append(Token(ps, le, "config_value", ident, kp, d, d[0] == "'", grp))
                ml = (d, ident, kp, grp)
                return
            if c == '"':
                m = _TOML_BASIC.match(text, pos + 1, le)
                k = m.end()
                ident, kp = cur()
                if k > pos + 1:
                    out.append(Token(pos + 1, k, "config_value", ident, kp, '"', False))
                pos = k + 1
                continue
            if c == "'":
                k = text.find("'", pos + 1, le)
                if k < 0:
                    k = le
                ident, kp = cur()
                if k > pos + 1:
                    out.append(Token(pos + 1, k, "config_value", ident, kp, "'", True))
                pos = k + 1
                continue
            m = _TOML_BARE.match(text, pos, le)
            if m is None:
                pos += 1
                continue
            if m.end() - pos >= 4 and m.group() not in ("true", "false"):
                ident, kp = cur()
                out.append(Token(pos, m.end(), "config_value", ident, kp, "", False))
            pos = m.end()

    for lm in _NL_PIECE.finditer(text):
        ls, le = lm.start(), lm.end()
        pos = ls
        if ml is not None:
            d, ident, kp, grp = ml
            k = close_of(d, pos, le)
            if k < 0:
                ps, pe = pos, le
                while ps < pe and text[ps] in " \t":
                    ps += 1
                while pe > ps and text[pe - 1] in " \t":
                    pe -= 1
                if pe > ps:
                    out.append(Token(ps, pe, "config_value", ident, kp, d, d[0] == "'", grp))
                continue
            ps = pos
            while ps < k and text[ps] in " \t":
                ps += 1
            if k > ps:
                out.append(Token(ps, k, "config_value", ident, kp, d, d[0] == "'", grp))
            ml = None
            pos = k + 3
        else:
            s = pos
            while s < le and text[s] in " \t":
                s += 1
            if s >= le:
                continue
            if st and s == ls and (_TOML_KEY.match(text, s, le) or
                                   (text[s] == "[" and re.match(r"\[\[?[A-Za-z_][\w. \"'-]*\]\]?[ \t]*(?:#.*)?$",
                                                                  text[s:le]))):
                st.clear()
            if not st:
                c = text[s]
                if c == "#":
                    _line_comment(out, text, s + 1, le, "#")
                    continue
                if c == "[":
                    hm = _TOML_HDR.match(text, s, le)
                    if hm:
                        section = _toml_norm(hm.group(1))
                    continue
                km = _TOML_KEY.match(text, s, le)
                if not km:
                    continue
                keytext = _toml_norm(km.group(1))
                base[0] = keytext.rsplit(".", 1)[-1]
                base[1] = f"{section}.{keytext}" if section else keytext
                pos = km.end()
            else:
                pos = s
        scan(pos, le)
    return out


# ---------------------------------------------------------------------------------------------
# INI / .env / .properties
# ---------------------------------------------------------------------------------------------
_ENV_KEY = re.compile(r"(?:export[ \t]+)?([^\s=#]+)[ \t]*=[ \t]*")
_INI_KEY = re.compile(r"([^=:\s][^=:]*?)[ \t]*[=:][ \t]*")
_PROP_KEY = re.compile(r"((?:[^\s=:\\]|\\.)+)(?:[ \t]*[=:][ \t]*|[ \t]+)")
_INI_HDR = re.compile(r"\[([^\]\r\n]*)\]")


def lex_kv(fi: FileInfo, flavor: str) -> list[Token]:
    text = fi.text
    out: list[Token] = []
    section = ""
    openq = None        # (quote, ident, kp, group, lines)
    pcont = None        # properties continuation (ident, kp, group)
    last = None         # (ident, kp, group) of the last ini key, for indented continuation lines
    comment_chars = {"env": "#", "ini": "#;", "properties": "#!"}[flavor]
    for lm in _NL_PIECE.finditer(text):
        ls, le = lm.start(), lm.end()
        s = ls
        while s < le and text[s] in " \t":
            s += 1
        if s >= le:
            continue
        e_all = le
        while e_all > s and text[e_all - 1] in " \t":
            e_all -= 1
        if openq is not None:
            q, ident, kp, grp, cnt = openq
            if q == '"':
                m = _YDQ.match(text, s, le)
                k = m.end()
                closed = k < le and text[k] == '"'
            else:
                k = text.find(q, s, le)
                closed = k >= 0
            piece_end = k if closed else e_all
            if piece_end > s:
                out.append(Token(s, piece_end, "config_value", ident, kp, q, q == "'", grp))
            openq = None if closed or cnt >= 500 else (q, ident, kp, grp, cnt + 1)
            continue
        if pcont is not None:
            ident, kp, grp = pcont
            end = e_all
            cont = _ends_odd_backslash(text, s, end)
            if cont:
                end -= 1
            if end > s:
                out.append(Token(s, end, "config_value", ident, kp, "", False, grp))
            pcont = pcont if cont else None
            continue
        if text[s] in comment_chars and (flavor != "ini" or s == ls or True):
            _line_comment(out, text, s + 1, e_all, text[s])
            continue
        if flavor == "ini":
            if text[s] == "[":
                hm = _INI_HDR.match(text, s, le)
                if hm:
                    section = hm.group(1).strip()
                    last = None
                    continue
            if s > ls and last is not None and "=" not in text[s:le] and ":" not in text[s:le]:
                if last[3] is not None and not last[3].group:
                    last[3].group = last[2]
                out.append(Token(s, e_all, "config_value", last[0], last[1], "", False, last[2]))
                continue
            km = _INI_KEY.match(text, s, le)
        elif flavor == "env":
            km = _ENV_KEY.match(text, s, le)
        else:
            km = _PROP_KEY.match(text, s, le)
        if km is None:
            continue
        key = km.group(1).strip()
        ident = key
        kp = f"{section}.{key}" if (flavor == "ini" and section) else key
        vs = km.end()
        if vs >= e_all:
            last = (ident, kp, f"k{s}", None)
            continue
        c = text[vs]
        if c == '"' or c == "'":
            if c == '"':
                m = _YDQ.match(text, vs + 1, e_all)
                k = m.end()
                closed = k < e_all and text[k] == '"'
            else:
                k = text.find("'", vs + 1, e_all)
                closed = k >= 0
            if closed:
                if k > vs + 1:
                    nt = None
                    if text[vs + 1] in "{[" and text[k - 1] in "}]":
                        nt = _nest_tokens(text, vs + 1, k, ident, kp, c == '"' and flavor != "properties",
                                          role="config_value")
                    out.append(Token(vs + 1, k, "config_value", ident, kp, c, c == "'"))
                    if nt is not None:
                        out.extend(nt)
                if flavor != "properties":
                    _trail_comment(out, text, k + 1, e_all, comment_chars)
                continue
            if flavor != "properties":
                grp = f"o{vs}"
                if e_all > vs + 1:
                    out.append(Token(vs + 1, e_all, "config_value", ident, kp, c, c == "'", grp))
                openq = (c, ident, kp, grp, 0)
                continue
        ve = e_all
        if flavor == "env":
            ci = text.find(" #", vs, ve)
            if ci >= 0:
                _trail_comment(out, text, ci, ve, "#")
                ve = ci
        elif flavor == "ini":
            for mk in (" ;", " #", "\t;", "\t#"):
                ci = text.find(mk, vs, ve)
                if ci >= 0:
                    _trail_comment(out, text, ci, ve, "#;")
                    ve = ci
        else:
            if _ends_odd_backslash(text, vs, ve):
                ve -= 1
                pcont = (ident, kp, f"p{vs}")
        while ve > vs and text[ve - 1] in " \t":
            ve -= 1
        tk = None
        if ve > vs:
            grp = pcont[2] if pcont and flavor == "properties" else ""
            nt = None
            if text[vs] in "{[" and text[ve - 1] in "}]" and not grp:
                nt = _nest_tokens(text, vs, ve, ident, kp, False, role="config_value")
            tk = Token(vs, ve, "config_value", ident, kp, "", False, grp)
            out.append(tk)
            if nt is not None:
                out.extend(nt)
        last = (ident, kp, f"k{s}", tk)
    return out


def _trail_comment(out: list, text: str, a: int, e: int, chars: str) -> None:
    while a < e and text[a] in " \t":
        a += 1
    if a < e and text[a] in chars:
        _line_comment(out, text, a + 1, e, text[a])


def _ends_odd_backslash(text: str, s: int, e: int) -> bool:
    n = 0
    while e > s and text[e - 1] == "\\":
        n += 1
        e -= 1
    return n % 2 == 1


# ---------------------------------------------------------------------------------------------
# XML / HTML
# ---------------------------------------------------------------------------------------------
_TAG_NAME = re.compile(r"[A-Za-z_:][\w:.\-]*")
_ATTR_NAME = re.compile(r"[^\s=/>\"'<]+")
_UNQ = re.compile(r"[^\s>]+")
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track",
         "wbr"}
_VALUE_ATTRS = {"value", "val", "content", "text", "data", "secret", "default"}
_HTML_EXT = ("html", "htm", "xhtml", "vue", "svelte", "jsp", "svg")


def _parse_tag(text: str, j: int, n: int):
    """-> (name, attrs[(name, vs, ve, quote)], selfclose, end) or None. j is at '<'."""
    m = _TAG_NAME.match(text, j + 1)
    if m is None:
        return None
    name = m.group()
    p = m.end()
    attrs = []
    while p < n:
        while p < n and text[p] in _WS:
            p += 1
        if p >= n:
            return None
        ch = text[p]
        if ch == ">":
            return name, attrs, False, p + 1
        if ch == "/" and text.startswith("/>", p):
            return name, attrs, True, p + 2
        if ch == "<":
            return None
        am = _ATTR_NAME.match(text, p)
        if am is None:
            p += 1
            continue
        an = am.group()
        p = am.end()
        q = p
        while q < n and text[q] in _WS:
            q += 1
        if q < n and text[q] == "=":
            q += 1
            while q < n and text[q] in _WS:
                q += 1
            if q >= n:
                return None
            if text[q] in "\"'":
                k = text.find(text[q], q + 1, q + 20001)
                if k < 0:
                    return None
                attrs.append((an, q + 1, k, text[q]))
                p = k + 1
            else:
                um = _UNQ.match(text, q)
                if um is None:
                    return None
                ve = um.end()
                if text[ve - 1] == "/" and ve < n and text[ve] == ">":
                    ve -= 1
                attrs.append((an, um.start(), ve, ""))
                p = ve
        else:
            p = am.end()
    return None


def lex_xml(fi: FileInfo) -> list[Token]:
    text = fi.text
    n = len(text)
    out: list[Token] = []
    ext = fi.rel.lower().rsplit(".", 1)[-1]
    html = ext in _HTML_EXT
    stack: list[tuple[str, str]] = []   # (tag name, label)

    def path() -> str:
        return ".".join(x[0] for x in stack)

    def emit_text(a: int, b: int, role: str) -> None:
        while a < b and text[a] in _WS:
            a += 1
        while b > a and text[b - 1] in _WS:
            b -= 1
        if b <= a:
            return
        label = stack[-1][1] if stack else ""
        _emit_lit(out, text, a, b, label, "", False, kp=path() if not html else "", role=role)

    i = 0
    trole = "prose" if html else "config_value"
    while i < n:
        j = text.find("<", i)
        emit_text(i, j if j >= 0 else n, trole)
        if j < 0:
            break
        if text.startswith("<!--", j):
            k = text.find("-->", j + 4)
            _emit_comment(out, text, j + 4, k if k >= 0 else n)
            i = k + 3 if k >= 0 else n
            continue
        if text.startswith("<![CDATA[", j):
            k = text.find("]]>", j + 9)
            end = k if k >= 0 else n
            label = stack[-1][1] if stack else ""
            _emit_lit(out, text, j + 9, end, label, "", False, kp=path(), role="config_value", pairs=True)
            i = k + 3 if k >= 0 else n
            continue
        if text.startswith("<?", j) or text.startswith("<!", j):
            k = text.find(">", j)
            i = k + 1 if k >= 0 else n
            continue
        if text.startswith("</", j):
            k = text.find(">", j)
            nm = text[j + 2:k if k >= 0 else n].strip()
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx][0] == nm:
                    del stack[idx:]
                    break
            i = k + 1 if k >= 0 else n
            continue
        tag = _parse_tag(text, j, n)
        if tag is None:
            i = j + 1
            continue
        name, attrs, selfclose, end = tag
        label = ""
        for want in ("key", "name", "id"):
            for an, vs, ve, q in attrs:
                if an.lower() == want and 0 < ve - vs <= 80 and not _has_break(text, vs, ve):
                    label = text[vs:ve]
                    break
            if label:
                break
        base_path = path()
        base_path = f"{base_path}.{name}" if base_path else name
        for an, vs, ve, q in attrs:
            if ve <= vs or an.lower().startswith("xmlns"):
                continue
            ident = an
            if label and an.lower() in _VALUE_ATTRS:
                ident = label
            _emit_lit(out, text, vs, ve, ident, q, False, kp=f"{base_path}@{an}", role="config_value")
        low = name.lower()
        if not selfclose and not (html and low in _VOID):
            stack.append((name, label or name))
            if html and low == "script" and not any(a[0].lower() == "src" for a in attrs):
                k = text.find("</", end)
                while k >= 0 and not text[k + 2:k + 8].lower() == "script":
                    k = text.find("</", k + 2)
                body_end = k if k >= 0 else n
                if body_end > end:
                    sc = _Scanner(text, _CFG["js"], out, lo=end)
                    sc.run(end, body_end)
                i = body_end
                continue
            if html and low == "style":
                k = text.lower().find("</style", end)
                i = k if k >= 0 else n
                continue
        i = end
    return out


# ---------------------------------------------------------------------------------------------
# nginx / apache style configs
# ---------------------------------------------------------------------------------------------
_CONF_TOK = re.compile(r"""(?<!\S)\#[^\r\n]*|"(?:[^"\\\r\n]|\\.)*"?|'(?:[^'\\\r\n]|\\.)*'?|[{};]|[^\s;{}"']+""")
_SETTERS = {"set", "proxy_set_header", "add_header", "fastcgi_param", "setenv", "setenvif", "header",
            "requestheader", "passenv", "env", "define", "uwsgi_param", "proxy_set_body", "more_set_headers",
            "map", "auth_param", "ssl_password_file"}
_NETRC_WORDS = {"machine", "login", "password", "account", "default", "macdef"}


def lex_conf(fi: FileInfo) -> list[Token]:
    text = fi.text
    out: list[Token] = []
    stack: list[str] = []
    netrc = fi.rel.lower().rsplit("/", 1)[-1] in (".netrc", "_netrc", "netrc")
    for lm in _NL_PIECE.finditer(text):
        ls, le = lm.start(), lm.end()
        s = ls
        while s < le and text[s] in " \t":
            s += 1
        if s >= le:
            continue
        if text[s] == "#":
            _line_comment(out, text, s + 1, le, "#")
            continue
        if text[s] == "<" and not text.startswith("<<", s):
            e = le
            while e > s and text[e - 1] in " \t":
                e -= 1
            if text.startswith("</", s):
                if stack:
                    stack.pop()
            elif text[e - 1:e] == ">":
                mm = re.match(r"<\s*([^\s>]+)", text[s:e])
                stack.append(mm.group(1) if mm else "")
            continue
        directive = ""
        args = 0
        prev = ""
        first_arg = ""
        for m in _CONF_TOK.finditer(text, s, le):
            ms, me = m.start(), m.end()
            tok = text[ms:me]
            c = tok[0]
            if c == "#" and ms > s and text[ms - 1] in " \t":
                _line_comment(out, text, ms + 1, me, "#")
                continue
            if c == "{":
                stack.append(directive)
                directive, args = "", 0
                continue
            if c == "}":
                if stack:
                    stack.pop()
                directive, args = "", 0
                continue
            if c == ";":
                directive, args = "", 0
                continue
            q = ""
            vs, ve = ms, me
            if c in "\"'":
                q = c
                vs = ms + 1
                ve = me - 1 if (me - ms >= 2 and text[me - 1] == c) else me
            if netrc and tok.lower() in _NETRC_WORDS:
                prev = tok.lower()
                if not directive:
                    directive = tok
                continue
            if q == "" and "=" in tok[1:-1] and (tok[0].isalpha() or tok[0] == "_"):
                eq = tok.index("=")
                if all(ch.isalnum() or ch in "_.-" for ch in tok[:eq]):
                    kp = ".".join([x for x in stack if x] + [tok[:eq]])
                    out.append(Token(ms + eq + 1, me, "config_value", tok[:eq], kp, "", False))
                    continue
            if not directive:
                directive = tok
                continue
            args += 1
            low = directive.lower()
            if netrc:
                ident = prev
            elif low in _SETTERS:
                if args == 1:
                    first_arg = text[vs:ve]
                    continue
                ident = first_arg
            else:
                ident = directive
            if ve > vs:
                kp = ".".join([x for x in stack if x] + [directive])
                out.append(Token(vs, ve, "config_value", ident, kp, q, q == "'"))
    return out



# ---------------------------------------------------------------------------------------------
# CSV / TSV
# ---------------------------------------------------------------------------------------------
def lex_csv(fi: FileInfo) -> list[Token]:
    text = fi.text
    out: list[Token] = []
    rel = fi.rel.lower()
    delim = ""
    header: list[str] = []
    first = True
    for lm in _NL_PIECE.finditer(text):
        ls, le = lm.start(), lm.end()
        if not delim:
            seg = text[ls:le]
            if rel.endswith(".tsv"):
                delim = "\t"
            else:
                delim = max(",;\t|", key=lambda d: seg.count(d))
                if seg.count(delim) == 0:
                    delim = ","
        cells: list[tuple[int, int, str]] = []
        p = ls
        while p <= le:
            while p < le and text[p] in " ":
                p += 1
            if p < le and text[p] == '"':
                q = p + 1
                while True:
                    k = text.find('"', q, le)
                    if k < 0:
                        k = le
                        break
                    if k + 1 < le and text[k + 1] == '"':
                        q = k + 2
                        continue
                    break
                cells.append((p + 1, k, '"'))
                nxt = text.find(delim, k, le)
                p = (nxt + 1) if nxt >= 0 else le + 1
            else:
                k = text.find(delim, p, le)
                e = k if k >= 0 else le
                ee = e
                while ee > p and text[ee - 1] in " ":
                    ee -= 1
                cells.append((p, ee, ""))
                p = e + 1
        if first:
            first = False
            texty = sum(1 for a, b, _ in cells if b > a and not text[a:b].replace(".", "").replace("-", "").isdigit())
            if texty >= max(1, len(cells) // 2):
                header = [text[a:b].strip() for a, b, _ in cells]
                continue
        for idx, (a, b, q) in enumerate(cells):
            if b - a < 2:
                continue
            name = header[idx] if idx < len(header) else ""
            out.append(Token(a, b, "config_value", name, name, q, False))
        if len(out) > MAX_CSV_TOKENS:
            break
    return out


# ---------------------------------------------------------------------------------------------
# Dockerfile
# ---------------------------------------------------------------------------------------------
_DK_INSTR = re.compile(r"[A-Za-z]+")
_DK_FIRST = re.compile(r"[^\s=]+")


def _docker_pairs(text: str, s: int, e: int, out: list, instr: str, forced: bool) -> None:
    if s >= e:
        return
    fm = _DK_FIRST.match(text, s, e)
    if fm is None:
        return
    has_eq = fm.end() < e and text[fm.end()] == "="
    if not has_eq and not forced:
        if instr == "ARG":
            return
        key = fm.group()
        vs = fm.end()
        while vs < e and text[vs] in " \t":
            vs += 1
        if vs < e:
            q = ""
            ve = e
            if ve - vs >= 2 and text[vs] in "\"'" and text[ve - 1] == text[vs]:
                q = text[vs]
                vs += 1
                ve -= 1
            if ve > vs:
                out.append(Token(vs, ve, "config_value", key.strip("\"'"), key, q, q == "'"))
        return
    pos = s
    while pos < e:
        while pos < e and text[pos] in " \t":
            pos += 1
        km = re.compile(r'("?)([^\s="]+)\1=').match(text, pos, e)
        if km is None:
            return
        key = km.group(2)
        pos = km.end()
        if pos >= e:
            return
        c = text[pos]
        if c == '"' or c == "'":
            if c == '"':
                m = _YDQ.match(text, pos + 1, e)
                k = m.end()
                closed = k < e and text[k] == '"'
            else:
                k = text.find("'", pos + 1, e)
                closed = k >= 0
                if not closed:
                    k = e
            if k > pos + 1:
                out.append(Token(pos + 1, k, "config_value", key, key, c, c == "'"))
            pos = k + 1 if closed else e
        else:
            k = pos
            while k < e and text[k] not in " \t":
                k += 1
            if k > pos:
                out.append(Token(pos, k, "config_value", key, key, "", False))
            pos = k


def lex_dockerfile(fi: FileInfo) -> list[Token]:
    text = fi.text
    out: list[Token] = []
    sc = _Scanner(text, _CFG["shell"], out)
    instr = ""
    cont = False
    for lm in _NL_PIECE.finditer(text):
        ls, le = lm.start(), lm.end()
        s = ls
        while s < le and text[s] in " \t":
            s += 1
        if s >= le:
            continue
        if text[s] == "#":
            _line_comment(out, text, s + 1, le, "#")
            continue
        e = le
        while e > s and text[e - 1] in " \t":
            e -= 1
        was_cont = cont
        cont = text[e - 1] == "\\"
        if cont:
            e -= 1
            while e > s and text[e - 1] in " \t":
                e -= 1
        rs = s
        if not was_cont:
            mm = _DK_INSTR.match(text, s, e)
            if mm is None:
                instr = ""
                continue
            instr = mm.group().upper()
            rs = mm.end()
            while rs < e and text[rs] in " \t":
                rs += 1
        if instr in ("ENV", "ARG", "LABEL"):
            _docker_pairs(text, rs, e, out, instr, was_cont)
        elif instr in ("FROM", "EXPOSE", "WORKDIR", "USER", "STOPSIGNAL", "VOLUME"):
            continue
        else:
            sc.lo = rs
            sc.assign = instr in ("RUN", "CMD", "ENTRYPOINT", "ONBUILD", "SHELL", "HEALTHCHECK")
            sc.pending = []
            sc.run(rs, e)
    return out


# ---------------------------------------------------------------------------------------------
# HCL key paths
# ---------------------------------------------------------------------------------------------
_HCL_BLOCK = re.compile(r'([A-Za-z_][\w.\-]*)((?:[ \t]+(?:"[^"\r\n]*"|[\w.\-]+))*)[ \t]*\{[ \t]*$')
_HCL_OBJ = re.compile(r"([\w.\-\"]+)[ \t]*=[ \t]*\{[ \t]*$")


def _hcl_prefixes(text: str) -> tuple[list[int], list[str]]:
    starts: list[int] = []
    prefixes: list[str] = []
    stack: list[str] = []
    for lm in re.finditer(r"[^\r\n]*(?:\r\n|\r|\n|$)", text):
        if lm.end() == lm.start():
            break
        ls = lm.start()
        starts.append(ls)
        prefixes.append(".".join(stack))
        line = lm.group().strip()
        if not line or line[0] in "#/":
            continue
        if line.startswith("}"):
            if stack:
                stack.pop()
            continue
        b = _HCL_BLOCK.match(line)
        if b:
            labels = [x.strip('"') for x in b.group(2).split()]
            stack.append(".".join([b.group(1)] + labels))
            continue
        o = _HCL_OBJ.match(line)
        if o:
            stack.append(o.group(1).strip('"'))
    return starts, prefixes


def lex_hcl(fi: FileInfo) -> list[Token]:
    toks = lex_code(fi, _CFG["hcl"])
    starts, prefixes = _hcl_prefixes(fi.text)
    for t in toks:
        if t.role == "comment":
            continue
        idx = bisect.bisect_right(starts, t.start) - 1
        pre = prefixes[idx] if idx >= 0 else ""
        t.key_path = ".".join(x for x in (pre, t.identifier) if x)
    return toks


# ---------------------------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------------------------
_HTTP_REQ = re.compile(r"(?m)^[ \t]*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)[ \t]+(?P<u>[^\s#]{4,})")


def _generic_all(fi: FileInfo) -> list[Token]:
    out: list[Token] = []
    lex_generic(fi.text, 0, len(fi.text), out)
    return out


def _dispatch(fi: FileInfo) -> list[Token]:
    fmt = fi.fmt
    text = fi.text
    if fmt == "code":
        cfg = _CFG.get(fi.lang)
        return lex_code(fi, cfg) if cfg is not None else _generic_all(fi)
    if fmt == "json":
        return lex_json(fi)
    if fmt == "yaml":
        return lex_yaml(fi)
    if fmt == "toml":
        return lex_toml(fi)
    if fmt in ("ini", "env", "properties"):
        return lex_kv(fi, fmt)
    if fmt == "xml":
        return lex_xml(fi)
    if fmt in ("markdown", "log"):
        out: list[Token] = []
        lex_prose(text, out, markdown=(fmt == "markdown"))
        return out
    if fmt == "csv":
        return lex_csv(fi)
    if fmt == "conf":
        return lex_conf(fi)
    if fmt == "dockerfile":
        return lex_dockerfile(fi)
    if fmt == "shell":
        return lex_code(fi, _CFG["shell"])
    if fmt == "hcl":
        return lex_hcl(fi)
    if fmt == "http":
        out = _generic_all(fi)
        for m in _HTTP_REQ.finditer(text):      # the request target is a value (url) like a Host header
            out.append(Token(m.start("u"), m.end("u"), "config_value", "url", "", "", False))
        return out
    if prose_like(fi.rel):
        out = []
        lex_prose(text, out, markdown=False)
        return out
    return _generic_all(fi)


# ---------------------------------------------------------------------------------------------
# key / value pairs embedded in comments, prose and string literals
# ---------------------------------------------------------------------------------------------
# A JSON or dict fragment in a comment (``// {"client_id": "..."}``), a log line (``query:{"k":"v"}``), commented
# out code (``# api_secret = '...'``) or an escaped JSON text inside a code literal (``"{\"k\":\"v\"}"``,
# ``"k=\"v\""``) carries the name of each value right before it. The format lexer sees one comment / prose /
# literal token; the quoted values inside it become nested ``string_literal`` tokens that carry their own key,
# so candidates get the name and the literal role they would have in a code or JSON file.
_EMB_KEY = r"[A-Za-z_$@][\w$.\-]{0,60}"
_EMB_PLAIN = re.compile(r"""(?<![\w$@.\-\\])(?:(?P<q>["'])(?P<qk>""" + _EMB_KEY + r""")(?P=q)|(?P<k>""" + _EMB_KEY
                        + r"""))[ \t]*(?::=|=>|=(?!=)|:(?!:))[ \t]*(?P<vq>["'])""")
_EMB_ESC = re.compile(r"""(?<![\w$@.\-])(?:\\(?P<q>["'])(?P<qk>""" + _EMB_KEY + r""")\\(?P=q)|(?P<k>""" + _EMB_KEY
                      + r"""))[ \t]*(?::|=(?!=))[ \t]*\\(?P<vq>["'])""")
_EMB_MAX = 512
_EMB_CAT = re.compile(r"[ \t]*\+[ \t]*")
_EMB_TEXT_ROLES = ("comment", "prose")


def _emb_scan(text: str, s: int, e: int, esc: bool, own_q: str, out: list, seen: set) -> None:
    """Quoted values of ``key: "v"`` / ``"key": "v"`` / ``key = 'v'`` pairs in text[s:e]. ``esc``: the quotes are
    backslash-escaped (``\\"``) because the fragment sits inside a string literal; ``own_q``: the quote of the
    enclosing literal, which cannot appear unescaped inside it (plain pairs must use the other quote)."""
    rx = _EMB_ESC if esc else _EMB_PLAIN
    pos = s
    while pos < e:
        m = rx.search(text, pos, e)
        if m is None:
            return
        pos = m.end()
        vq = m.group("vq")
        if not esc and vq == own_q:
            continue
        vs = m.end()
        term = "\\" + vq if esc else vq
        ve = text.find(term, vs, min(e, vs + _EMB_MAX + 1))
        if ve <= vs:
            continue
        val = text[vs:ve]
        if len(val) < 3 or "\\" in val or any(ch in val for ch in " \t\r\n") or (not esc and vq in val):
            continue
        if not esc and ve + 1 < e and (text[ve + 1].isalnum() or text[ve + 1] == "_"):
            continue                     # 'abc'def: an apostrophe, not a closing quote
        if (vs, ve) in seen:
            continue
        seen.add((vs, ve))
        key = m.group("qk") or m.group("k")
        out.append(Token(vs, ve, "string_literal", key, "", vq, False))
        pos = ve + len(term)
        # ``key: "abc" + "def"``: each further piece of a '+' chain is a literal under the same key
        while pos < e:
            cm = _EMB_CAT.match(text, pos, e)
            if cm is None or not text.startswith(term, cm.end()):
                break
            ps = cm.end() + len(term)
            pe = text.find(term, ps, min(e, ps + _EMB_MAX + 1))
            if pe <= ps or "\\" in text[ps:pe] or any(ch in text[ps:pe] for ch in " \t\r\n") or (
                    not esc and vq in text[ps:pe]) or (ps, pe) in seen:
                break
            seen.add((ps, pe))
            out.append(Token(ps, pe, "string_literal", key, "", vq, False))
            pos = pe + len(term)


def _embedded(out: list[Token], text: str) -> list[Token]:
    """Add nested tokens for the quoted values of key/value pairs inside comment, prose and literal tokens."""
    seen = {(t.start, t.end) for t in out}
    extra: list[Token] = []
    find = text.find
    for t in out:
        s, e = t.start, t.end
        if e - s < 6:
            continue
        role = t.role
        if role in _EMB_TEXT_ROLES:
            if find('"', s, e) < 0 and find("'", s, e) < 0:
                continue
            _emb_scan(text, s, e, False, "", extra, seen)
            if find('\\"', s, e) >= 0 or find("\\'", s, e) >= 0:
                _emb_scan(text, s, e, True, "", extra, seen)
        elif role == "string_literal":
            q = t.quote if len(t.quote) == 1 else ""      # triple-quoted text may hold both quotes
            if not t.raw and (find('\\"', s, e) >= 0 or find("\\'", s, e) >= 0):
                _emb_scan(text, s, e, True, q, extra, seen)
            if find('"', s, e) >= 0 or find("'", s, e) >= 0:
                _emb_scan(text, s, e, False, q, extra, seen)
    if extra:
        out.extend(extra)
    return out


def _finish(out: list[Token], text: str) -> list[Token]:
    n = len(text)
    find = text.find
    good: list[Token] = []
    for t in out:
        s, e = t.start, t.end
        if s < 0 or e <= s or e > n:
            continue
        if find("\n", s, e) >= 0 or find("\r", s, e) >= 0:
            continue
        good.append(t)
    good.sort(key=lambda t: (t.start, t.end))
    return good


def lex(fi: FileInfo) -> list[Token]:
    if fi.binary or fi.restricted or not fi.text:
        return []
    try:
        longs = long_line_spans(fi)
        if longs:       # over-long lines are blanked: the format lexer sees the other lines at their own offsets
            fi = view_without_long(fi, longs)
    except Exception as exc:  # noqa: BLE001
        log(f"long-line view for {fi.rel}: {type(exc).__name__}", "warn")
    try:
        out = _dispatch(fi)
    except Exception as exc:  # never raise: fall back to the generic lexer
        log(f"lexer fallback for {fi.rel}: {type(exc).__name__}", "warn")
        try:
            out = _generic_all(fi)
        except Exception:
            out = []
    try:
        out = _embedded(out, fi.text)
    except Exception as exc:  # noqa: BLE001 - the format tokens stay valid without the nested ones
        log(f"embedded pairs for {fi.rel}: {type(exc).__name__}", "warn")
    return _finish(out, fi.text)
