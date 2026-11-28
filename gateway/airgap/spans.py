"""Span normalisation (spec 9.1): one line, sorted, merged, never cutting an escape sequence."""
from __future__ import annotations

import dataclasses
import re
from collections import defaultdict

from .model import FileInfo, MaskSpan

# one backslash escape: \xHH, \uHHHH, \UHHHHHHHH, \N{NAME}, octal, or backslash + any char except a line break
ESC = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|N\{[^}\r\n]{0,96}\}|[0-7]{1,3}|[^\r\n])")
_NL = re.compile(r"[\r\n]+")
_LOOKBACK = 110          # longest escape we care about (\N{...}) plus slack


def escape_at(text: str, pos: int, lo_limit: int = 0) -> tuple[int, int] | None:
    """(start, end) of the escape sequence that strictly contains ``pos`` (start < pos < end), else None.

    Scans a bounded window before ``pos``; the window start is moved back over a backslash run so that the
    parity of backslashes is right.
    """
    if pos <= lo_limit:
        return None
    lo = max(lo_limit, pos - _LOOKBACK)
    while lo > lo_limit and text[lo - 1] == "\\":
        lo -= 1
    i = lo
    find = text.find
    while i < pos:
        j = find("\\", i, pos)
        if j < 0:
            return None
        m = ESC.match(text, j)
        k = m.end() if m else j + 1
        if j < pos < k:
            return j, k
        i = k
    return None


def _line_bounds(fi: FileInfo, pos: int) -> tuple[int, int]:
    line = fi.line_of(pos)
    return fi.line_span(line)


def _fix_escapes(fi: FileInfo, s: int, e: int) -> tuple[int, int]:
    ls, le = _line_bounds(fi, s)
    esc = escape_at(fi.text, s, ls)
    if esc:
        s = esc[0]                                     # widen to the escape's backslash
    esc = escape_at(fi.text, e, ls)
    if esc:
        e = esc[1] if esc[1] <= le else esc[0]         # widen, or cut before it at a line end
    return s, e


def _pieces(text: str, s: int, e: int):
    """Split [s, e) at line breaks into non-empty pieces."""
    if "\n" not in text[s:e] and "\r" not in text[s:e]:
        yield s, e
        return
    cur = s
    for m in _NL.finditer(text, s, e):
        if m.start() > cur:
            yield cur, m.start()
        cur = m.end()
    if cur < e:
        yield cur, e


def _merge_into(cur: MaskSpan, nxt: MaskSpan) -> None:
    if nxt.end > cur.end:
        cur.end = nxt.end
    if cur.kind == "generic" and nxt.kind != "generic":
        cur.kind = nxt.kind
    if not cur.quote and nxt.quote:
        cur.quote, cur.raw = nxt.quote, nxt.raw
    if nxt.confirmed:
        cur.confirmed = True


def normalize(spans: list[MaskSpan], files: dict[str, FileInfo]) -> dict[str, list[MaskSpan]]:
    """Per file: in range, without line breaks, escape-safe, sorted, overlapping/adjacent spans merged.

    Input spans are not modified; the result holds fresh MaskSpan objects whose ``value`` is the exact text.
    A span crossing a line break is split into its per-line pieces. ``surrogate`` is cleared whenever the
    bounds change.
    """
    by_file: dict[str, list[MaskSpan]] = defaultdict(list)
    for sp in spans:
        fi = files.get(sp.file)
        if fi is None or fi.binary:
            continue
        n = len(fi.text)
        s, e = max(0, int(sp.start)), min(n, int(sp.end))
        if s >= e:
            continue
        for ps, pe in _pieces(fi.text, s, e):
            if sp.quote and not sp.raw:
                ps, pe = _fix_escapes(fi, ps, pe)
            if ps >= pe:
                continue
            same = (ps, pe) == (sp.start, sp.end)
            by_file[sp.file].append(dataclasses.replace(
                sp, start=ps, end=pe, value=fi.text[ps:pe],
                encoding=sp.encoding if same else "", decoded=sp.decoded if same else "",
                surrogate=sp.surrogate if same and sp.value == fi.text[ps:pe] else ""))

    out: dict[str, list[MaskSpan]] = {}
    for rel, lst in by_file.items():
        text = files[rel].text
        lst.sort(key=lambda x: (x.start, -x.end))
        merged: list[MaskSpan] = []
        for sp in lst:
            if merged and sp.start <= merged[-1].end:
                cur = merged[-1]
                if sp.confirmed:
                    cur.confirmed = True
                if sp.end > cur.end or sp.kind != cur.kind:
                    old = (cur.start, cur.end)
                    _merge_into(cur, sp)
                    if (cur.start, cur.end) != old:
                        cur.value = text[cur.start:cur.end]
                        cur.encoding = cur.decoded = cur.surrogate = ""
                continue
            merged.append(sp)
        # a merge can join two pieces of different lines only through a line break, which no piece holds
        merged = [m for m in merged if m.start < m.end and "\n" not in m.value and "\r" not in m.value]
        if merged:
            out[rel] = merged
    return out
