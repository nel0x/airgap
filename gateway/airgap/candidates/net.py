"""G10: network candidates (IPv4/IPv6/CIDR, host names, URL authorities, user@host:, cloud endpoints).

Generators propose; plausibility (public vs internal, version look-alikes, ...) is judged later by rules.
Only filters against *obvious* non-hosts live here: file names, Java/Go package paths, attribute chains.
Every regex is linear (no nested quantifiers); spans never contain a newline.
"""
from __future__ import annotations

import ipaddress
import re

from .. import data
from ..model import Candidate, FileInfo, Token

# ---------------------------------------------------------------------------------------------- constants

PSEUDO_TLDS = frozenset({"internal", "local", "lan", "corp", "intranet", "home", "localdomain", "private",
                         "priv", "intra", "cluster", "svc", "arpa", "lab", "docker", "k8s", "vpn", "dmz"})

# 2-letter / English-word TLDs that double as file extensions
FILE_EXT_TLDS = frozenset({"py", "sh", "md", "rs", "pl", "pm", "cc", "so", "zip", "mov", "ai", "ps", "ml", "tf",
                           "sv", "mm", "gd", "gs", "cr", "ls", "mk", "cl", "ad"})

# TLDs that are ordinary words: attribute chains such as ``user.name`` look like hosts
WEAK_TLDS = frozenset({"name", "info", "app", "dev", "new", "host", "page", "site", "online", "group", "link",
                       "email", "list", "one", "run", "top", "win", "bot", "work", "live", "zone", "data", "cat",
                       "pro", "fun", "now", "day", "tools", "team", "date", "help", "click", "life", "world",
                       "tech", "cloud", "design", "life", "work", "show", "game", "games", "media", "news",
                       "city", "center", "company", "digital", "direct", "network", "systems", "services",
                       "solutions", "software", "support", "today", "place", "plus", "review", "reviews",
                       "rocks", "red", "blue", "green", "black", "pink", "id", "is", "it", "me", "to", "in",
                       "at", "be", "do", "no", "my", "as", "am", "us", "so", "by", "la", "re"})

CODE_WORDS = frozenset({"self", "this", "cls", "os", "sys", "np", "pd", "window", "document", "console", "process",
                        "module", "exports", "req", "res", "request", "response", "config", "settings", "ctx",
                        "context", "args", "kwargs", "props", "state", "data", "user", "users", "item", "items",
                        "obj", "object", "result", "results", "error", "err", "event", "el", "node", "json",
                        "math", "string", "array", "list", "dict", "str", "int", "bool", "file", "path", "fs",
                        "json", "logger", "log", "env", "params", "query", "body", "headers", "session", "db",
                        "model", "models", "form", "view", "views", "app", "api", "client", "server", "service",
                        "test", "tests", "util", "utils", "lib", "src", "main", "base", "core", "common",
                        "java", "javax", "android", "kotlin", "scala", "org", "net", "io", "com"})

REV_ROOTS = frozenset({"com", "org", "net", "io", "de", "fr", "nl", "ch", "at", "uk", "edu", "gov", "eu", "us",
                       "co", "me", "dev", "app", "cn", "jp", "ru", "br", "es", "it", "pl", "se", "no", "dk", "fi"})

HOST_KEYS = ("host", "server", "endpoint", "url", "uri", "addr", "address", "domain", "proxy", "registry", "remote",
             "origin", "bind", "listen", "upstream", "cname", "dns", "gateway", "relay", "broker", "mirror",
             "nameserver", "fqdn", "hostname", "site", "baseurl", "base_url", "backend", "target", "peer", "node")

WORD_CTX = re.compile(r"(?:server|host|hostname|endpoint|domain|url|ssh|scp|sftp|rsync|connect|ping|curl|wget|"
                      r"telnet|nslookup|dig|resolve|upstream|proxy|nameserver|origin|cname|via|mirror)"
                      r"[ \t]*[=:]?[ \t]*[\"'(]?$", re.I)

# ---------------------------------------------------------------------------------------------- regexes

_IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?![\w])(?!\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]{2,60}(?:/\d{1,3})?(?![\w])")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://")
_AUTH = re.compile(r"[^/?#\s\"'<>`\\)\x00]*")
_NAME = re.compile(r"(?<![A-Za-z0-9_.\-])[A-Za-z0-9_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)+")
_LABEL_OK = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_\-]*[A-Za-z0-9_])?$")
_PORT = re.compile(r":\d{2,5}(?!\d)")
_SSH_BEFORE = re.compile(r"\b(?:ssh|scp|sftp|rsync|mosh)\b", re.I)
_SINGLE_AFTER_AT = re.compile(r"(?<![\w.%+\-])[A-Za-z0-9_][\w.+\-]{0,40}@([A-Za-z0-9_][A-Za-z0-9_\-]*)(?=:[\w/~.])")


def _valid_octets(s: str) -> bool:
    return all(int(p) <= 255 for p in s.split("."))


def _ipv6_spans(text: str, out: dict) -> None:
    if ":" not in text:
        return
    for m in _IPV6.finditer(text):
        s, e = m.start(), m.end()
        raw = m.group()
        prefix = ""
        if "/" in raw:
            raw, _, prefix = raw.partition("/")
            if not prefix.isdigit() or int(prefix) > 128:
                prefix = ""
        if raw.count(":") < 2:
            continue
        cand = raw
        # trim trailing separators ("fe80::1:" at the end of a sentence)
        while cand and cand[-1] in ".:" and not cand.endswith("::"):
            cand = cand[:-1]
        if not cand or cand.count(":") < 2:
            continue
        try:
            addr = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        digits = sum(c in "0123456789abcdefABCDEF" for c in cand)
        if cand.count(":") < 3 and digits < 3 and addr != ipaddress.IPv6Address("::1"):
            continue
        if cand != raw:
            prefix = ""
        end = s + len(cand)
        if prefix:
            out[(s, end + 1 + len(prefix))] = "cidr"
        else:
            out[(s, end)] = "ip"


def _ipv4_spans(text: str, out: dict) -> None:
    if "." not in text:
        return
    for m in _IPV4.finditer(text):
        if not _valid_octets(m.group(1)):
            continue
        pre = m.group(2)
        if pre is not None and int(pre) <= 32:
            out[(m.start(), m.end())] = "cidr"
        else:
            out[(m.start(1), m.end(1))] = "ip"


def _split_name(name: str):
    labels = name.split(".")
    if len(name) > 253 or any(not l or len(l) > 63 or not _LABEL_OK.match(l) for l in labels):
        return None
    return labels


def _is_ipv4_text(name: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", name))


def _url_hosts(text: str, out: dict, covered: list) -> None:
    if "://" not in text:
        return
    for m in _URL.finditer(text):
        a = m.end()
        am = _AUTH.match(text, a)
        auth = am.group()
        if not auth:
            continue
        pos = a
        for part in auth.split(","):
            host_start = pos
            if "@" in part:
                at = part.rfind("@")
                host_start = pos + at + 1
                hostport = part[at + 1:]
            else:
                hostport = part
            pos += len(part) + 1
            if hostport[:1] == "[":                    # bracketed IPv6 literal: the span is the address only
                rb = hostport.find("]")
                if rb > 2:
                    addr = hostport[1:rb].split("%", 1)[0]
                    try:
                        ipaddress.IPv6Address(addr)
                    except ValueError:
                        continue
                    out[(host_start + 1, host_start + 1 + len(addr))] = "ip"
                continue
            if not hostport:
                continue
            name = hostport.split(":", 1)[0]
            if not name or _is_ipv4_text(name):
                continue
            labels = _split_name(name)
            if labels is None or name.isdigit():
                continue
            s, e = host_start, host_start + len(name)
            out[(s, e)] = "host"
            covered.append((s, e))


def _is_covered(s: int, e: int, covered: list) -> bool:
    return any(cs <= s and e <= ce for cs, ce in covered)


def _accept_plain_name(text: str, s: int, e: int, labels: list, hint: bool, strict: bool) -> bool:
    tld = labels[-1]
    low = tld.lower()
    if tld != low and tld != tld.upper():          # "Foo.Bar", "end.It": class names / sentence boundaries
        return False
    if low not in _TLDS and low not in PSEUDO_TLDS:
        return False
    if all(l.isdigit() for l in labels):
        return False
    prev = text[s - 1] if s > 0 else ""
    prev2 = text[s - 2] if s > 1 else ""
    nxt = text[e] if e < len(text) else ""
    if prev and (prev in "{$" or prev == "\\"):
        return False
    at_ctx = prev == "@"
    port_ctx = bool(_PORT.match(text, e))
    if at_ctx:
        # e-mail domains belong to G11; keep only user@host:path / ssh-style
        if not (nxt == ":" and e + 1 < len(text) and text[e + 1] not in " \t") \
                and not _SSH_BEFORE.search(text[max(0, s - 90):s]):
            if low not in PSEUDO_TLDS:
                return False
        return True
    if prev == "/" and prev2 != "/":                 # path component such as docs/readme.md
        return False
    word_ctx = bool(WORD_CTX.search(text[max(0, s - 24):s]))
    strong = port_ctx or word_ctx or hint
    if low in PSEUDO_TLDS:
        return True
    n = len(labels)
    if low in FILE_EXT_TLDS and n <= 2 and not port_ctx:
        return False
    if strong:
        return True
    if nxt == "(":
        return False
    first = labels[0].lower()
    # reversed-domain package paths (com.acme.core.io, org.foo.bar.dev)
    if n >= 3 and first in REV_ROOTS and low not in ("com", "net", "org"):
        return False
    weak = len(low) == 2 or low in WEAK_TLDS
    if not weak:
        return True
    reg = labels[-2].lower()
    if first in CODE_WORDS and n <= 3:
        return False
    if strict:
        return n >= 3 or (reg not in _COMMON and reg not in CODE_WORDS)
    return True


def _scan(text: str, hint: bool = False, strict: bool = False) -> list[tuple[int, int, str]]:
    n = len(text)
    if n < 4:
        return []
    out: dict[tuple[int, int], str] = {}
    covered: list[tuple[int, int]] = []
    _ipv4_spans(text, out)
    _ipv6_spans(text, out)
    _url_hosts(text, out, covered)
    # user@host:path with single-label host (ssh/scp), e.g. deploy@db1:/srv
    if "@" in text:
        for m in _SINGLE_AFTER_AT.finditer(text):
            if "." not in m.group(1):
                out[(m.start(1), m.end(1))] = "host"
    if "." in text:
        for m in _NAME.finditer(text):
            s, e = m.start(), m.end()
            name = m.group()
            while name and name[-1] in "-.":
                name = name[:-1]
                e -= 1
            if "." not in name or _is_covered(s, e, covered) or _is_ipv4_text(name):
                continue
            labels = _split_name(name)
            if labels is None:
                continue
            if _accept_plain_name(text, s, e, labels, hint, strict):
                out[(s, e)] = "host"
    return sorted((s, e, k) for (s, e), k in out.items())


def scan_plain(text: str) -> list[tuple[int, int, str]]:
    """(start, end, kind) spans of network values inside a plain string; offsets relative to ``text``."""
    return _scan(text)


# ---------------------------------------------------------------------------------------------- generate

def _ident_hint(identifier: str, key_path: str) -> bool:
    key = (identifier or key_path.rsplit(".", 1)[-1]).lower()
    return any(h in key for h in HOST_KEYS)


def make_candidate(fi: FileInfo, tok: Token, s: int, e: int, kind: str, gen: str) -> Candidate:
    line = fi.line_of(s)
    ls = fi.line_starts[line - 1] if fi.line_starts else 0
    return Candidate(
        file=fi.rel, start=s, end=e, value=fi.text[s:e], kind=kind, generators={gen}, syntax_role=tok.role,
        identifier=(tok.identifier or "").lower(), key_path=tok.key_path, line=line, col=s - ls + 1,
        line_text=fi.line_text(line)[:2000] if fi.line_starts else "", quote=tok.quote, raw=tok.raw)


def _shell_gaps(text: str, tokens: list[Token]):
    """Line pieces of at least 4 chars that lie outside every lexer token (unquoted shell words)."""
    from . import TokIndex
    n = len(text)
    for a, b in TokIndex(tokens).gaps(0, n):
        pos = a
        while pos < b:
            nl = text.find("\n", pos, b)
            e = b if nl < 0 else nl
            if e - pos >= 4:
                yield pos, e
            pos = e + 1


def generate(fi: FileInfo, tokens: list[Token]) -> list[Candidate]:
    if fi.binary or fi.restricted:
        return []
    cands: dict[tuple[int, int, str], Candidate] = {}
    text = fi.text
    if fi.fmt == "shell":
        # command words outside quotes, comments and assignments: hosts of ssh/scp/rsync/curl arguments
        for a, b in _shell_gaps(text, tokens):
            for s, e, kind in _scan(text[a:b]):
                key = (a + s, a + e, kind)
                if key not in cands:
                    c = make_candidate(fi, Token(a, b, "config_value"), a + s, a + e, kind, "G10")
                    c.syntax_role = "cli_arg"
                    cands[key] = c
    for tok in tokens:
        if tok.end - tok.start < 4:
            continue
        seg = text[tok.start:tok.end]
        if "." not in seg and ":" not in seg:
            continue
        hint = _ident_hint(tok.identifier, tok.key_path)
        strict = tok.role in ("comment", "prose")
        for s, e, kind in _scan(seg, hint, strict):
            a, b = tok.start + s, tok.start + e
            key = (a, b, kind)
            if key not in cands:
                cands[key] = make_candidate(fi, tok, a, b, kind, "G10")
    return list(cands.values())


_TLDS = data.load("tlds")
_COMMON = data.load("common_words")
