"""Restore from mapping.json (spec 9.6): offline, deterministic, longest match first.

The matcher is a trie-shaped regex: at every text position the cost is bounded by the trie depth, not by
the number of surrogates, and leftmost-longest semantics hold because siblings differ in their first char
and a terminal node tries its (longer) children before ending. Mappings too deep for ``re`` fall back to a
plain length-bucket scan with the same semantics.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import io as aio
from .util import log


def _trie(keys) -> dict:
    root: dict = {}
    for k in keys:
        node = root
        for ch in k:
            node = node.setdefault(ch, {})
        node[""] = True
    return root


def _node_source(node: dict) -> str:
    term = "" in node
    alts = []
    for ch in sorted(c for c in node if c != ""):
        child = node[ch]
        lit = [ch]
        while len(child) == 1 and "" not in child:   # path compression
            (c2, nxt), = child.items()
            lit.append(c2)
            child = nxt
        alts.append(re.escape("".join(lit)) + _node_source(child))
    if not alts:
        return ""
    if len(alts) == 1 and not term:
        return alts[0]
    body = "(?:" + "|".join(alts) + ")"
    return body + "?" if term else body


def trie_source(keys) -> str:
    keys = [k for k in keys if k]
    if not keys:
        return "(?!)"
    return _node_source(_trie(keys))


class Matcher:
    """Leftmost-longest literal matcher over a fixed key set."""

    def __init__(self, keys):
        self.keys = frozenset(k for k in keys if k)
        self.pattern = None
        self.lookahead = None
        self._lengths = sorted({len(k) for k in self.keys}, reverse=True)
        self._first = None
        if not self.keys:
            return
        try:
            src = trie_source(self.keys)
            self.pattern = re.compile(src)
            self.lookahead = re.compile("(?=(" + src + "))")
        except (RecursionError, re.error, OverflowError, MemoryError, ValueError):
            log("restore matcher: trie regex unavailable, using the bucket scan", "warn")
            self.pattern = self.lookahead = None
            firsts = sorted({k[0] for k in self.keys})
            self._first = re.compile("[" + "".join(re.escape(c) for c in firsts) + "]")

    def _scan(self, text: str, overlapping: bool):
        keys, lengths, first = self.keys, self._lengths, self._first
        i, n = 0, len(text)
        while i < n:
            m = first.search(text, i)
            if m is None:
                return
            p = m.start()
            for L in lengths:
                if p + L <= n and text[p:p + L] in keys:
                    yield p, p + L, text[p:p + L]
                    i = p + 1 if overlapping else p + L
                    break
            else:
                i = p + 1

    def finditer(self, text: str):
        """Non-overlapping (start, end, key), scanning left to right exactly like restore."""
        if not self.keys:
            return iter(())
        if self.pattern is not None:
            return ((m.start(), m.end(), m.group()) for m in self.pattern.finditer(text))
        return self._scan(text, False)

    def overlapping(self, text: str):
        """(start, end, key) of the longest key starting at every position where one starts."""
        if not self.keys:
            return iter(())
        if self.lookahead is not None:
            return ((m.start(), m.start() + len(m.group(1)), m.group(1)) for m in self.lookahead.finditer(text))
        return self._scan(text, True)

    def search_any(self, text: str) -> bool:
        if not self.keys:
            return False
        if self.pattern is not None:
            return self.pattern.search(text) is not None
        return next(self._scan(text, False), None) is not None

    def sub(self, text: str, mapping: dict[str, str]) -> tuple[str, int]:
        if not self.keys:
            return text, 0
        if self.pattern is not None:
            return self.pattern.subn(lambda m: mapping[m.group()], text)
        parts, cur, n = [], 0, 0
        for s, e, k in self._scan(text, False):
            parts.append(text[cur:s])
            parts.append(mapping[k])
            cur = e
            n += 1
        if not n:
            return text, 0
        parts.append(text[cur:])
        return "".join(parts), n


def restore_text(text: str, matcher: Matcher, mapping: dict[str, str]) -> str:
    return matcher.sub(text, mapping)[0]


def restore(src: Path, dst: Path, map_path: Path) -> None:
    try:
        mapping = aio.read_mapping(Path(map_path))
    except (OSError, ValueError) as exc:
        log(f"mapping unreadable ({type(exc).__name__}): copying files unchanged", "warn")
        mapping = {}
    mapping = {k: v for k, v in mapping.items() if k}
    matcher = Matcher(mapping) if mapping else None
    dst = Path(dst)
    dst.mkdir(parents=True, exist_ok=True)
    n_files = n_hits = 0
    for rel, p in aio.list_files(Path(src)):
        try:
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            log(f"cannot read a file: {type(exc).__name__}", "warn")
            continue
        data = raw
        if matcher is not None and raw:
            new, n = matcher.sub(aio.decode(raw), mapping)
            if n:
                data = aio.encode(new)
                n_hits += n
        aio.write_file(dst, rel, data)
        n_files += 1
    log(f"restore: files={n_files} replacements={n_hits} keys={len(mapping)}")
