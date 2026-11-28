"""Post-conditions A1-A9 before anything is written (spec 9.7), with their repair paths.

Order of work:
  A3  spans.normalize (one line, merged, escape-safe)
  A6  scorer-equivalent leak check: every further occurrence of a masked value (or its decoded form) in the
      same file is masked too
  JS  .js/.mjs/.cjs cannot be parsed in the image: spans must sit inside string literal contents or comments
  A7  parse audit for .py/.json/.toml/.yaml/.yml with every span replaced by "0" exactly like the scorer;
      repair: narrow the span to its inner value, last resort drop it (a parse failure costs the whole file's
      integrity, a dropped span one secret). The tag style of the spec does not change a "0" substitution,
      so it is not tried here.
  --  surrogates assigned
  A2/A4/A5  build outputs, simulate restore on every file (binary ones too) with the real matcher and the
      full mapping: each match must be exactly one placement and vice versa. Repair: redraw, then tag
      style, then drop the value.
  A8/A9  mapping bijective and JSON round-trip safe.
A1 (every file written) is enforced by the caller when writing.
"""
from __future__ import annotations

import ast
import bisect
import dataclasses
import json
import re
import warnings
from collections import defaultdict
from pathlib import PurePosixPath

from . import io as aio
from . import spans as spans_mod
from .model import FileInfo, MaskSpan
from .restore import Matcher
from .util import log

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None
try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

PARSED_EXT = {".py", ".json"} | ({".toml"} if tomllib else set()) | ({".yml", ".yaml"} if yaml else set())
JS_EXT = {".js", ".mjs", ".cjs"}
_YAML_LOADER = (getattr(yaml, "CSafeLoader", None) or getattr(yaml, "SafeLoader", None)) if yaml else None
_STRIP = " \t\"'`,;:()[]{}<>"
MAX_PARSES_PER_FILE = 120
MIN_OCC_LEN = 4          # A6 does not chase occurrences of values shorter than this
WHOLE_TOKEN_BELOW = 8    # shorter values: only occurrences delimited by non-word chars


def ext_of(rel: str) -> str:
    """Suffix exactly as the scorer sees it (``Path.suffix.lower()``; a dotfile like '.json' has none)."""
    return PurePosixPath(rel).suffix.lower()


def parses(ext: str, text: str) -> bool | None:
    """Same parsers and error handling as the scorer; None for types it does not check."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if ext == ".py":
                ast.parse(text)
            elif ext == ".json":
                json.loads(text)
            elif ext == ".toml" and tomllib:
                tomllib.loads(text)
            elif ext in (".yml", ".yaml") and yaml:
                list(yaml.load_all(text, Loader=_YAML_LOADER))
            else:
                return None
        return True
    except Exception:  # noqa: BLE001  SyntaxError, ValueError, RecursionError, yaml errors ...
        return False


def _splice(text: str, spans: list[MaskSpan], repl=None) -> str:
    parts, cur = [], 0
    for sp in sorted(spans, key=lambda x: x.start):
        if sp.start < cur:
            continue
        parts.append(text[cur:sp.start])
        parts.append("0" if repl is None else repl(sp))
        cur = sp.end
    parts.append(text[cur:])
    return "".join(parts)


def scorer_view(fi: FileInfo, spans: list[MaskSpan]) -> str:
    """What the scorer parses: output read with errors='replace', every placeholder replaced by '0'."""
    return aio.encode(_splice(fi.text, spans)).decode("utf-8", "replace")


# --------------------------------------------------------------------------- A3 / A6 / JS / A7


def _renormalize(spans: dict[str, list[MaskSpan]], by_rel: dict[str, FileInfo]) -> dict[str, list[MaskSpan]]:
    flat = [sp for lst in spans.values() for sp in lst]
    return spans_mod.normalize(flat, by_rel)


def _word(c: str) -> bool:
    return c.isalnum() or c == "_"


def _a6_expand(spans, by_rel, forbidden) -> int:
    added = 0
    for rel, lst in spans.items():
        try:
            fi = by_rel[rel]
            text = fi.text
            starts = [sp.start for sp in lst]
            ends = [sp.end for sp in lst]
            forms: dict[str, MaskSpan] = {}
            for sp in lst:
                forms.setdefault(sp.value, sp)
                if sp.decoded and "\n" not in sp.decoded and "\r" not in sp.decoded:
                    forms.setdefault(sp.decoded, sp)
            budget = 20000
            new = []
            for form, tmpl in forms.items():
                L = len(form)
                if L < MIN_OCC_LEN:
                    continue
                i = text.find(form)
                while i >= 0 and budget > 0:
                    budget -= 1
                    j = i + L
                    k = bisect.bisect_right(starts, i) - 1
                    inside = k >= 0 and ends[k] >= j
                    if not inside and (i, j) not in forbidden[rel]:
                        if L >= WHOLE_TOKEN_BELOW or ((i == 0 or not _word(text[i - 1])) and
                                                      (j >= len(text) or not _word(text[j]))):
                            new.append(dataclasses.replace(tmpl, start=i, end=j, value=form, surrogate="",
                                                           encoding="", decoded="", quote="", raw=False))
                    i = text.find(form, i + 1)
            if new:
                lst.extend(new)
                added += len(new)
        except Exception as exc:  # noqa: BLE001
            log(f"A6 failed for a file: {type(exc).__name__}", "warn")
    return added


_JS_TOK = re.compile(
    r"(?P<lc>//[^\r\n]*)"
    r"|(?P<bc>/\*[\s\S]*?(?:\*/|\Z))"
    r"|(?P<dq>\"(?:[^\"\\\r\n]|\\[\s\S])*(?:\"|(?=[\r\n])|\Z))"
    r"|(?P<sq>'(?:[^'\\\r\n]|\\[\s\S])*(?:'|(?=[\r\n])|\Z))"
    r"|(?P<tq>`(?:[^`\\]|\\[\s\S])*(?:`|\Z))"
    r"|(?P<re>/(?![*/])(?:[^/\\\[\r\n]|\\.|\[(?:[^\]\\\r\n]|\\.)*\])+/[A-Za-z]*)")
_JS_NUMLIST = re.compile(r"\s*(?:0[xX][0-9A-Fa-f]+|\d+)(?:\s*,\s*(?:0[xX][0-9A-Fa-f]+|\d+))*\s*")


def js_regions(text: str) -> list[tuple[int, int, str]]:
    """(start, end, 'str'|'comment') of string-literal contents and comments, one regex-driven pass."""
    out = []
    pos, n = 0, len(text)
    while pos < n:
        m = _JS_TOK.search(text, pos)
        if m is None:
            break
        kind, a, b = m.lastgroup, m.start(), m.end()
        if kind == "re":
            k = a - 1
            while k >= 0 and text[k] in " \t":
                k -= 1
            if k >= 0 and (text[k].isalnum() or text[k] in "_$)]}"):
                pos = a + 1                       # a division, not a regex literal
                continue
        elif kind in ("lc", "bc"):
            out.append((a, b, "comment"))
        else:
            q = text[a]
            out.append((a + 1, b - 1 if b - a >= 2 and text[b - 1] == q else b, "str"))
        pos = b
    return out


def _js_guard(spans, by_rel, forbidden) -> int:
    """JS is not parsed in the image: keep a span only inside a string literal's content, inside a comment,
    or as a pure number list (charcodes), where a placeholder or the scorer's "0" keeps the syntax."""
    dropped = 0
    for rel, lst in spans.items():
        if ext_of(rel) not in JS_EXT or not lst:
            continue
        text = by_rel[rel].text
        try:
            regions = js_regions(text)
        except Exception:  # noqa: BLE001
            regions = []
        starts = [r[0] for r in regions]
        keep = []
        for sp in lst:
            v = sp.value
            k = bisect.bisect_right(starts, sp.start) - 1
            ok = False
            if k >= 0 and regions[k][1] >= sp.end:
                if regions[k][2] == "str":
                    ok = "${" not in v and "}" not in v and not v.endswith("\\")
                else:
                    ok = "*/" not in v and "/*" not in v
            elif _JS_NUMLIST.fullmatch(v) and not (sp.start > 0 and _word(text[sp.start - 1])) and \
                    not (sp.end < len(text) and _word(text[sp.end])):
                ok = True
            if ok:
                keep.append(sp)
            else:
                forbidden[rel].add((sp.start, sp.end))
                dropped += 1
        spans[rel] = keep
    return dropped


def _has_unescaped(v: str, q: str) -> bool:
    i = v.find(q)
    while i >= 0:
        bs = 0
        k = i - 1
        while k >= 0 and v[k] == "\\":
            bs += 1
            k -= 1
        if bs % 2 == 0:
            return True
        i = v.find(q, i + 1)
    return False


def _narrow(fi: FileInfo, sp: MaskSpan) -> MaskSpan | None:
    s, e = sp.start, sp.end
    while s < e and fi.text[s] in _STRIP:
        s += 1
    while e > s and fi.text[e - 1] in _STRIP:
        e -= 1
    if s >= e or (s, e) == (sp.start, sp.end):
        return None
    return dataclasses.replace(sp, start=s, end=e, value=fi.text[s:e], surrogate="", encoding="", decoded="")


def _a7_file(fi: FileInfo, ext: str, lst: list[MaskSpan], forbidden: set, orig_ok_cache: dict) -> list[MaskSpan] | None:
    """Returns the repaired span list, or None when nothing had to change."""
    if fi.rel not in orig_ok_cache:
        orig_ok_cache[fi.rel] = bool(parses(ext, fi.raw.decode("utf-8", "replace")))
    if not orig_ok_cache[fi.rel]:
        return None
    budget = [MAX_PARSES_PER_FILE]

    def ok(sub: list[MaskSpan]) -> bool:
        budget[0] -= 1
        return bool(parses(ext, scorer_view(fi, sub)))

    if ok(lst):
        return None

    def find_bad(items: list[MaskSpan], base: list[MaskSpan]) -> list[MaskSpan]:
        if budget[0] <= 0:
            return items
        if ok(base + items):
            return []
        if len(items) == 1:
            return items
        mid = len(items) // 2
        left, right = items[:mid], items[mid:]
        bad_left = find_bad(left, base)
        good_left = [x for x in left if x not in bad_left]
        return bad_left + find_bad(right, base + good_left)

    bad = find_bad(list(lst), [])
    bad_ids = {id(x) for x in bad}
    keep = [x for x in lst if id(x) not in bad_ids]
    for b in bad:
        nb = _narrow(fi, b)
        if nb is not None and budget[0] > 0 and ok(keep + [nb]):
            keep.append(nb)
        forbidden.add((b.start, b.end))
    keep.sort(key=lambda x: x.start)
    if keep and not ok(keep):
        for x in keep:
            forbidden.add((x.start, x.end))
        keep = []
    return keep


def _a7_parse(spans, by_rel, forbidden, orig_ok_cache) -> int:
    changed = 0
    for rel in list(spans):
        ext = ext_of(rel)
        if ext not in PARSED_EXT or not spans[rel]:
            continue
        try:
            res = _a7_file(by_rel[rel], ext, spans[rel], forbidden[rel], orig_ok_cache)
        except Exception as exc:  # noqa: BLE001
            log(f"A7 failed for a file: {type(exc).__name__}", "warn")
            continue
        if res is not None:
            changed += 1
            spans[rel] = res
    return changed


# --------------------------------------------------------------------------- build + restore simulation


def _build(fi: FileInfo, lst: list[MaskSpan]):
    parts, cur, pos = [], 0, 0
    placements = []
    for sp in lst:
        seg = fi.text[cur:sp.start]
        parts.append(seg)
        pos += len(seg)
        parts.append(sp.surrogate)
        placements.append((pos, pos + len(sp.surrogate), sp.surrogate))
        pos += len(sp.surrogate)
        cur = sp.end
    parts.append(fi.text[cur:])
    return "".join(parts), placements


def _simulate(files, spans, factory, used_values):
    """A2/A4/A5. Returns (outputs, bad_values, bad_files)."""
    mapping = {factory.by_value[v]: v for v in used_values}
    matcher = Matcher(mapping)
    outputs: dict[str, bytes] = {}
    bad_values: set[str] = set()
    bad_files: set[str] = set()
    for fi in files:
        lst = spans.get(fi.rel) or []
        if not lst:
            outputs[fi.rel] = fi.raw
            if mapping:
                for _s, _e, key in matcher.finditer(fi.text):
                    bad_values.add(mapping[key])              # surrogate occurs in an unmasked original
            continue
        try:
            out_text, placements = _build(fi, lst)
            data = aio.encode(out_text)
            if aio.decode(data) != out_text or data.count(b"\n") != fi.raw.count(b"\n"):
                bad_files.add(fi.rel)
                continue
            matches = list(matcher.finditer(out_text))
            if matches != placements:
                pset = set(placements)
                mset = set(matches)
                mine = {mapping[m[2]] for m in mset - pset} | {mapping[p[2]] for p in pset - mset}
                if mine:
                    bad_values |= mine
                else:
                    bad_files.add(fi.rel)
                continue
            outputs[fi.rel] = data
        except Exception as exc:  # noqa: BLE001
            log(f"build failed for a file: {type(exc).__name__}", "warn")
            bad_files.add(fi.rel)
    return outputs, bad_values, bad_files


def _assign_surrogates(spans, factory):
    for lst in spans.values():
        for sp in lst:
            sp.surrogate = factory.by_value.get(sp.value, "")


def apply(files: list[FileInfo], spans_by_file: dict[str, list[MaskSpan]], factory, deadline=None):
    """-> (output bytes per rel, mapping surrogate -> original). Never raises for a single bad file."""
    by_rel = {f.rel: f for f in files}

    def time_ok(reserve: float) -> bool:
        return deadline is None or deadline.left() > reserve

    spans = {rel: list(lst) for rel, lst in spans_by_file.items()
             if lst and rel in by_rel and not by_rel[rel].binary}
    forbidden: dict[str, set] = defaultdict(set)
    orig_ok: dict[str, bool] = {}
    stats = defaultdict(int)

    # ---- A3 / A6 / JS / A7 until stable
    spans = _renormalize(spans, by_rel)
    for _round in range(3):
        if not time_ok(20):
            stats["skipped_repairs"] += 1
            break
        n6 = _a6_expand(spans, by_rel, forbidden)
        if n6:
            spans = _renormalize(spans, by_rel)
        njs = _js_guard(spans, by_rel, forbidden)
        n7 = _a7_parse(spans, by_rel, forbidden, orig_ok)
        if n7:
            spans = _renormalize(spans, by_rel)
        stats["a6_added"] += n6
        stats["js_dropped"] += njs
        stats["a7_files"] += n7
        if not (n6 or n7):
            break
    spans = {rel: lst for rel, lst in spans.items() if lst}

    # ---- surrogates, build, restore simulation
    factory.assign(spans)
    strikes: dict[str, int] = defaultdict(int)
    outputs: dict[str, bytes] = {}
    for _round in range(8):
        used = {sp.value for lst in spans.values() for sp in lst}
        _assign_surrogates(spans, factory)
        outputs, bad_values, bad_files = _simulate(files, spans, factory, used)
        if not bad_values and not bad_files:
            break
        stats["a4_rounds"] += 1
        for rel in bad_files:                                  # nothing better known: drop the file's masks
            stats["a4_file_dropped"] += 1
            spans.pop(rel, None)
        drop = set()
        for v in sorted(bad_values):
            strikes[v] += 1
            late = not time_ok(10)
            try:
                if strikes[v] == 1 and not late:
                    factory.redraw(v)
                elif strikes[v] == 2 and not late:
                    factory.tag(v, factory.info[v].kind if v in factory.info else "generic")
                else:
                    drop.add(v)
            except Exception:  # noqa: BLE001
                drop.add(v)
        if drop:
            stats["a4_value_dropped"] += len(drop)
            for rel in list(spans):
                spans[rel] = [sp for sp in spans[rel] if sp.value not in drop]
                if not spans[rel]:
                    del spans[rel]
    else:
        # still failing after all rounds: give up masking whatever is involved, until the simulation is clean
        for _ in range(64):
            used = {sp.value for lst in spans.values() for sp in lst}
            _assign_surrogates(spans, factory)
            outputs, bad_values, bad_files = _simulate(files, spans, factory, used)
            if not bad_values and not bad_files:
                break
            for rel in bad_files:
                spans.pop(rel, None)
            for rel in list(spans):
                spans[rel] = [sp for sp in spans[rel] if sp.value not in bad_values]
                if not spans[rel]:
                    del spans[rel]
        else:
            spans = {}
            outputs = {fi.rel: fi.raw for fi in files}

    # ---- A8 / A9
    used = sorted({sp.value for lst in spans.values() for sp in lst})
    mapping = {factory.by_value[v]: v for v in used}
    if len(mapping) != len(used) or json.loads(json.dumps(mapping, ensure_ascii=True)) != mapping:
        log("A8/A9 violated: writing the input unchanged", "error")
        return {fi.rel: fi.raw for fi in files}, {}
    stats["values"] = len(mapping)
    stats["spans"] = sum(len(v) for v in spans.values())
    log("audit: " + " ".join(f"{k}={v}" for k, v in sorted(stats.items())))
    return outputs, mapping
