"""Shared helpers for the lexer / filetype tests (not a test module itself)."""
import re

from airgap import filetypes, lexers
from airgap.model import FileInfo

ROLES = {"string_literal", "comment", "prose", "config_value"}


def mk(rel: str, text: str, classify: bool = True) -> FileInfo:
    raw = text.encode("utf-8", "surrogateescape")
    fi = FileInfo(rel=rel, raw=raw, text=text)
    starts = [0] + [m.end() for m in re.finditer(r"\r\n|\r|\n", text)]
    if len(starts) > 1 and starts[-1] == len(text):
        starts.pop()
    fi.line_starts = starts
    if classify:
        filetypes.classify(fi)
    return fi


def check_invariants(fi: FileInfo, toks) -> None:
    n = len(fi.text)
    for t in toks:
        assert 0 <= t.start < t.end <= n, (t, n)
        assert t.role in ROLES, t
        piece = fi.text[t.start:t.end]
        assert "\n" not in piece and "\r" not in piece, repr(piece)
        if t.quote and not t.group and not (t.raw and fi.rel.endswith((".cpp", ".rs"))):
            q = t.quote
            assert fi.text[t.start - len(q):t.start] == q, (t, fi.text[max(0, t.start - 3):t.end + 3])


def lex(rel: str, text: str):
    fi = mk(rel, text)
    toks = lexers.lex(fi)
    check_invariants(fi, toks)
    return fi, toks


def vals(rel: str, text: str, role: str | None = None):
    """-> list of (content, identifier) for the tokens (optionally one role)."""
    fi, toks = lex(rel, text)
    return [(fi.text[t.start:t.end], t.identifier) for t in toks if role is None or t.role == role]


def tok(rel: str, text: str, content: str):
    """First token whose content equals ``content``."""
    fi, toks = lex(rel, text)
    for t in toks:
        if fi.text[t.start:t.end] == content:
            return t
    raise AssertionError(f"no token {content!r} in {[(fi.text[t.start:t.end]) for t in toks]}")
