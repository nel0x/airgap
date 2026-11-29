"""Post-conditions A1-A9 before anything is written (spec 9.7), with their repair paths.

Order of work:
  A3  spans.normalize (one line, merged, escape-safe)
  A6  scorer-equivalent leak check: every further occurrence of a masked value (or its decoded form) in the
      same file is masked too; a value masked only fail-closed is not repeated at all (GATEWAY_A6_UNCONFIRMED),
      nor is a value too plain to be the same secret elsewhere (short, dictionary word: GATEWAY_A6_SPECIFIC)
  JS  .js/.mjs/.cjs cannot be parsed in the image: spans must sit inside string literal contents or comments
  A7  parse audit for .py/.json/.toml/.yaml/.yml with every span replaced by "0" exactly like the scorer;
      repair: narrow the span to its inner value, last resort drop it (a parse failure costs the whole file's
      integrity, a dropped span one secret). The tag style of the spec does not change a "0" substitution,
      so it is not tried here.
  --  surrogates assigned
  A2/A4/A5  build outputs, simulate restore on every file (binary ones too) with the real matcher and the
      full mapping: each match must be exactly one placement and vice versa. Repair per value: redraw, then
      tag style, then drop the value; per file: tag style for all its values, then give up its masks. Every
      file that loses masks this way is reported as unprotected (never silently published as success).
  A10 diff locality: a line diff between input and output must touch masked spans only. A surrogate that
      happens to share characters with the text next to it lets a diff align across the gap, and the unmasked
      characters in between then look modified. Repair: redraw the neighbouring surrogate (bounded, accepted
      only when the simulation stays clean and the number of such lines goes down).
  A8/A9  mapping bijective and JSON round-trip safe.
A1 (every file written) is enforced by the caller when writing.
"""
from __future__ import annotations

import ast
import bisect
import dataclasses
import difflib
import time
import json
import re
import warnings
from collections import defaultdict
from pathlib import PurePosixPath

from . import io as aio
from . import spans as spans_mod
from .decide import _specific
from .model import FileInfo, MaskSpan
from .restore import Matcher
from .util import env, log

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
A6_LIMIT_ENV = "GATEWAY_A6_LIMIT"   # "0": repeat unconfirmed masks everywhere in code too (ablation switch)
A6_UNCONFIRMED_ENV = "GATEWAY_A6_UNCONFIRMED"   # none (default) | tokens: the earlier code-tokens-only repeat
A6_SPECIFIC_ENV = "GATEWAY_A6_SPECIFIC"         # on (default) | off: repeat plain values (short, words) too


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


def _token_lookup(fi: FileInfo):
    """(starts, ends) of the merged lexer token spans of a code file, or None when A6 is not limited there."""
    if getattr(fi, "fmt", "") != "code" or not getattr(fi, "token_spans", None):
        return None
    starts: list[int] = []
    ends: list[int] = []
    for a, b in sorted(fi.token_spans):
        if starts and a < ends[-1]:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)
    return starts, ends


def _in_token(lookup, i: int, j: int) -> bool:
    starts, ends = lookup
    k = bisect.bisect_right(starts, i) - 1
    return k >= 0 and ends[k] >= j


_NAME_LIKE = re.compile(r"[A-Za-z_$]+")


def _name_like(form: str) -> bool:
    """Letters and underscores only: in code outside literals and comments such text is a name."""
    return bool(_NAME_LIKE.fullmatch(form))


A6_ONE_PASS_ABOVE = 2000     # forms per file: above this one literal matcher replaces one search per form


def _find_all(text: str, form: str):
    i = text.find(form)
    while i >= 0:
        yield i
        i = text.find(form, i + 1)


def _occurrences(text: str, forms: dict):
    """(form, template span, start positions) for every form long enough to be repeated.

    One ``str.find`` loop per form reads the file once per form: fine for a source file, minutes for a data
    file with tens of thousands of values. Such a file is read once with a matcher over all its forms, which
    reports the longest form starting at each position (a shorter form starting there lies inside it)."""
    live = {f: t for f, t in forms.items() if len(f) >= MIN_OCC_LEN}
    if len(live) <= A6_ONE_PASS_ABOVE:
        for form, tmpl in live.items():
            yield form, tmpl, _find_all(text, form)
        return
    found: dict[str, list[int]] = defaultdict(list)
    for st, _e, key in Matcher(live).overlapping(text):
        found[key].append(st)
    for form, tmpl in live.items():
        if form in found:
            yield form, tmpl, found[form]


def _a6_expand(spans, by_rel, forbidden, stats=None) -> int:
    """Every further occurrence of a masked value (or its decoded form) in the same file is masked too.

    A value that is masked only fail-closed (no confirmed span of it in this file) is not repeated: such a
    mask is a guess, most guesses are not secrets, and a repeat costs one changed line per occurrence while it
    can save at most the one secret (decide does not propagate fail-closed values either, spec 8.9). Measured
    on the tuning folds without Mellum2: about a third of all damaged lines came from these repeats, against
    one leaked secret. With GATEWAY_A6_UNCONFIRMED=tokens such a value is repeated as before: in code files
    with lexer tokens only inside a literal / comment / config token, never in code (a short value can sit
    inside a longer identifier), elsewhere everywhere.

    Nor is a value repeated that decide would not propagate either (decide._specific: shorter than 6
    characters, a dictionary word, a common credential or placeholder, a short number): such a value further
    down the file is that word again (a function name, a heading, a project name), not the secret; a wrong
    mask of it is multiplied by every occurrence. Labelled secrets of that kind that occur twice in their file
    are rare (2 on the tuning folds, against dozens of lines changed by these repeats). The original spans
    are never touched."""
    added = 0
    limit_on = (env(A6_LIMIT_ENV, "1").strip() or "1") != "0"
    skip_unconfirmed = limit_on and (env(A6_UNCONFIRMED_ENV, "none").strip().lower() or "none") != "tokens"
    only_specific = env(A6_SPECIFIC_ENV, "on").strip().lower() != "off"
    # ident (default): a name-like value (identifier-shaped, not random) is never repeated into code outside
    # literals and comments, confirmed or not (there it is a name); "confirmed" = only unconfirmed values are limited,
    # "tokens" = nothing is repeated outside tokens. Measured: no additional leak on dev for any of the three.
    code_mode = env("GATEWAY_A6_CODE", "ident")
    for rel, lst in spans.items():
        try:
            fi = by_rel[rel]
            text = fi.text
            starts = [sp.start for sp in lst]
            ends = [sp.end for sp in lst]
            forms: dict[str, MaskSpan] = {}
            confirmed: set[str] = set()
            for sp in lst:
                forms.setdefault(sp.value, sp)
                if getattr(sp, "confirmed", True):
                    confirmed.add(sp.value)
                if sp.decoded and "\n" not in sp.decoded and "\r" not in sp.decoded:
                    forms.setdefault(sp.decoded, sp)
                    if getattr(sp, "confirmed", True):
                        confirmed.add(sp.decoded)
            lookup = _token_lookup(fi) if limit_on else None
            budget = 20000
            new = []
            for form, tmpl, hits in _occurrences(text, forms):
                if skip_unconfirmed and form not in confirmed:
                    if stats is not None:
                        stats["a6_unconfirmed"] += 1
                    continue
                if only_specific and not _specific(form):
                    if stats is not None:
                        stats["a6_plain"] += 1
                    continue
                L = len(form)
                for i in hits:
                    if budget <= 0:
                        break
                    budget -= 1
                    j = i + L
                    k = bisect.bisect_right(starts, i) - 1
                    inside = k >= 0 and ends[k] >= j
                    if not inside and (i, j) not in forbidden[rel]:
                        if lookup is not None and not _in_token(lookup, i, j) and (
                                form not in confirmed or code_mode == "tokens"
                                or (code_mode == "ident" and _name_like(form))):
                            if stats is not None:
                                stats["a6_limited"] += 1
                        elif L >= WHOLE_TOKEN_BELOW or ((i == 0 or not _word(text[i - 1])) and
                                                        (j >= len(text) or not _word(text[j]))):
                            new.append(dataclasses.replace(tmpl, start=i, end=j, value=form, surrogate="",
                                                           encoding="", decoded="", quote="", raw=False))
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


def _template_pieces(text: str, a: int, b: int) -> list[tuple[int, int, str]]:
    """String parts of a template literal's content [a, b): the ``${...}`` substitutions are code, not text
    (a placeholder there breaks the syntax: ``${obj.0.x}``)."""
    out = []
    cur, i = a, a
    while i < b:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "$" and i + 1 < b and text[i + 1] == "{":
            if i > cur:
                out.append((cur, i, "str"))
            depth, j = 1, i + 2
            while j < b and depth:
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            cur = i = j
            continue
        i += 1
    if b > cur:
        out.append((cur, b, "str"))
    return out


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
        elif kind == "tq":
            out += _template_pieces(text, a + 1, b - 1 if b - a >= 2 and text[b - 1] == "`" else b)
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


LOCALITY_MAX_LINE = 2000     # A10 skips longer lines (quadratic diff)
LOCALITY_ROUNDS = 4
LOCALITY_SCAN_S = 4.0        # wall time of the first A10 scan; lines it did not reach are left out for good
LOCALITY_START_S = 40.0      # A10 runs only with this much time left, a redraw round with LOCALITY_ROUND_S
LOCALITY_ROUND_S = 20.0
LOCALITY_MAX_TARGETS = 400   # redraws per round (each one is checked against every surrogate)


class _OutOfTime(Exception):
    pass


def _bleeds(by_rel: dict[str, FileInfo], spans: dict[str, list[MaskSpan]], only: set | None = None,
            budget_s: float | None = None, stop_at: float | None = None, seen: set | None = None
            ) -> list[tuple[str, str]]:
    """A10: (value left of the gap, value right of it) for every diff segment outside all masked spans.

    One character diff per masked line costs up to line length squared, so the scan has a time budget: lines
    are taken shortest first, ``seen`` receives the (file, line) pairs that were compared, and a later call
    passes them back as ``only`` so that two scans always cover the same lines. ``stop_at`` (monotonic time)
    aborts a scan that must not be cut short, with _OutOfTime."""
    work = []
    for rel, lst in spans.items():
        fi = by_rel.get(rel)
        if fi is None or not lst or not fi.line_starts:
            continue
        by_line: dict[int, list[MaskSpan]] = defaultdict(list)
        for sp in lst:
            by_line[fi.line_of(sp.start)].append(sp)
        for line, sps in by_line.items():
            if only is not None and (rel, line) not in only:
                continue
            ls, le = fi.line_span(line)
            if le - ls <= LOCALITY_MAX_LINE:
                work.append((le - ls, rel, line, ls, le, sps))
    work.sort(key=lambda w: w[:3])
    out = []
    end = None if budget_s is None else time.monotonic() + budget_s
    for _len, rel, line, ls, le, sps in work:
        now = time.monotonic()               # per line: one diff of a long line can take a large part of a second
        if stop_at is not None and now > stop_at:
            raise _OutOfTime
        if end is not None and now > end:
            break
        fi = by_rel[rel]
        if seen is not None:
            seen.add((rel, line))
        a = fi.text[ls:le]
        parts, cur = [], ls
        for sp in sps:
            parts += [fi.text[cur:sp.start], sp.surrogate]
            cur = sp.end
        parts.append(fi.text[cur:le])
        b = "".join(parts)
        masked = [(sp.start - ls, sp.end - ls) for sp in sps]
        for op, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if op in ("replace", "delete") and not any(s < i2 and i1 < e for s, e in masked):
                left = [sp for sp in sps if sp.end - ls <= i1]
                right = [sp for sp in sps if sp.start - ls >= i2]
                out.append((left[-1].value if left else "", right[0].value if right else ""))
    return out


def _assign_surrogates(spans, factory):
    for lst in spans.values():
        for sp in lst:
            sp.surrogate = factory.by_value.get(sp.value, "")


def apply(files: list[FileInfo], spans_by_file: dict[str, list[MaskSpan]], factory, deadline=None,
          report: dict | None = None):
    """-> (output bytes per rel, mapping surrogate -> original). Never raises for a single bad file.

    A file whose output fails the restore simulation is retried once with every one of its values in tag
    style; if it still fails, its masks are given up and it is listed in ``report["unprotected"]`` (as is
    every file that should have masked a value that had to be dropped). The caller decides what an
    unprotected file means (see cli: default exit 0, GATEWAY_STRICT=1 refuses to publish)."""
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
            if _round == 0 and time_ok(6):
                # too late for the expansion and its repair rounds, but never too late for the two checks
                # that keep a masked file parseable
                stats["js_dropped"] += _js_guard(spans, by_rel, forbidden)
                if _a7_parse(spans, by_rel, forbidden, orig_ok):
                    stats["a7_files"] += 1
                    spans = _renormalize(spans, by_rel)
            break
        n6 = _a6_expand(spans, by_rel, forbidden, stats)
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
    intended = {rel: {sp.value for sp in lst} for rel, lst in spans.items()}
    unprotected: set[str] = set()

    def lose_values(vals) -> None:
        """Values whose masks are given up: every file that should have masked them is unprotected."""
        for rel, vs in intended.items():
            if vs & vals:
                unprotected.add(rel)

    factory.deadline = deadline
    factory.assign(spans)
    strikes: dict[str, int] = defaultdict(int)
    file_strikes: dict[str, int] = defaultdict(int)
    outputs: dict[str, bytes] = {}
    for _round in range(8):
        used = {sp.value for lst in spans.values() for sp in lst}
        _assign_surrogates(spans, factory)
        outputs, bad_values, bad_files = _simulate(files, spans, factory, used)
        if not bad_values and not bad_files:
            break
        stats["a4_rounds"] += 1
        for rel in sorted(bad_files):
            # first failure: every value of the file in tag style; second: the file's masks are given up
            file_strikes[rel] += 1
            late = not time_ok(10)
            retagged = False
            if file_strikes[rel] == 1 and not late:
                try:
                    for v in sorted({sp.value for sp in spans.get(rel, [])}):
                        factory.tag(v, factory.info[v].kind if v in factory.info else "generic")
                    retagged = True
                    stats["a4_file_tagged"] += 1
                except Exception:  # noqa: BLE001
                    retagged = False
            if not retagged:
                stats["a4_file_dropped"] += 1
                spans.pop(rel, None)
                unprotected.add(rel)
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
            lose_values(drop)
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
                unprotected.add(rel)
            lose_values(bad_values)
            for rel in list(spans):
                spans[rel] = [sp for sp in spans[rel] if sp.value not in bad_values]
                if not spans[rel]:
                    del spans[rel]
        else:
            spans = {}
            outputs = {fi.rel: fi.raw for fi in files}
            unprotected |= set(intended)

    # ---- A10: diff locality (only when the simulation above ended clean)
    if spans and not unprotected and env("GATEWAY_A10", "on") != "off" and time_ok(LOCALITY_START_S):
        start_state = {sp.value: factory.by_value.get(sp.value) for lst in spans.values() for sp in lst}
        try:
            tried: dict[str, int] = defaultdict(int)
            scanned: set = set()
            bleeds = _bleeds(by_rel, spans, budget_s=LOCALITY_SCAN_S, seen=scanned)
            stats["a10_lines"] = len(bleeds)
            stop_at = None if deadline is None else deadline.hard - 8.0
            for rnd in range(LOCALITY_ROUNDS):
                if not bleeds or not time_ok(LOCALITY_ROUND_S):
                    break
                # the right neighbour first, the left one when the right one was already redrawn
                targets = []
                for lv, rv in bleeds:
                    pick = [v for v in ((rv, lv) if rnd % 2 == 0 else (lv, rv)) if v and tried[v] < 2]
                    if pick and pick[0] not in targets:
                        targets.append(pick[0])
                if not targets:
                    break
                before = {}
                for v in targets[:LOCALITY_MAX_TARGETS]:
                    if not time_ok(LOCALITY_ROUND_S - 5.0):
                        break
                    before[v] = factory.by_value[v]
                    tried[v] += 1
                    factory.redraw(v)
                targets = list(before)
                if not targets:
                    break
                used = {sp.value for lst in spans.values() for sp in lst}
                _assign_surrogates(spans, factory)
                outs2, bad_values, bad_files = _simulate(files, spans, factory, used)
                after = (_bleeds(by_rel, spans, only=scanned, stop_at=stop_at)
                         if not (bad_values or bad_files) else None)
                if after is None or len(after) >= len(bleeds):
                    for v, s in before.items():           # no gain or not restorable: take the redraws back
                        factory._register(v, s)
                    _assign_surrogates(spans, factory)
                    outs2, bad_values, bad_files = _simulate(files, spans, factory, used)
                    if bad_values or bad_files:
                        raise RuntimeError("A10 revert did not reproduce the clean state")
                    outputs = outs2
                    continue
                outputs, bleeds = outs2, after
                stats["a10_redrawn"] += len(targets)
            stats["a10_left"] = len(bleeds)
        except Exception as exc:  # noqa: BLE001  never publish a half-repaired state: back to the audited one
            log(f"A10 failed ({type(exc).__name__}): keeping the surrogates from before", "warn")
            ok_back = False
            try:
                for v, s in start_state.items():
                    if s is not None:
                        factory._register(v, s)
                _assign_surrogates(spans, factory)
                outputs, bad_values, bad_files = _simulate(files, spans, factory, set(start_state))
                ok_back = not (bad_values or bad_files)
            except Exception:  # noqa: BLE001
                ok_back = False
            if not ok_back:
                log("A10 rollback failed: writing the input unchanged", "error")
                unprotected |= set(intended)
                if report is not None:
                    report["unprotected"] = set(unprotected)
                return {fi.rel: fi.raw for fi in files}, {}

    # ---- A8 / A9
    used = sorted({sp.value for lst in spans.values() for sp in lst})
    mapping = {factory.by_value[v]: v for v in used}
    if len(mapping) != len(used) or json.loads(json.dumps(mapping, ensure_ascii=True)) != mapping:
        log("A8/A9 violated: writing the input unchanged", "error")
        unprotected |= set(intended)
        if report is not None:
            report["unprotected"] = set(unprotected)
        return {fi.rel: fi.raw for fi in files}, {}
    if unprotected:
        stats["unprotected_files"] = len(unprotected)
        log(f"audit: {len(unprotected)} files lost masks after failed repairs", "error")
    if report is not None:
        report["unprotected"] = set(unprotected)
    stats["values"] = len(mapping)
    stats["spans"] = sum(len(v) for v in spans.values())
    log("audit: " + " ".join(f"{k}={v}" for k, v in sorted(stats.items())))
    return outputs, mapping
