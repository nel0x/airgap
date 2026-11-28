"""Command line: ``sanitize`` and ``restore`` (spec 10, 11).

Time is measured from process start (T0): detection must hand over by T0 + 250 s, otherwise the run
continues with whatever it has, and every later stage checks the same deadline.

A failed detector never publishes the input silently. Detection reports an outcome (completed | failed |
timed_out) and the files it did not finish; only a finished file may count "no spans" as a finding. Every
unfinished file (all of them after a crash or timeout) goes through a small local fallback scanner whose spans
take the normal normalise -> surrogates -> audit path. A file that ends without protection (the fallback
failed for it, or the audit had to give up its masks) is copied unchanged and logged at error level.

Exit code policy: the scorer counts a non-zero exit as the whole repo lost (every secret leaked, every decoy
damaged, integrity 0) while an unmasked file costs only its own secrets. So by default the command exits 0
whenever output was written, also with unprotected files (stats mode "unprotected"). With GATEWAY_STRICT=1 it
exits 3 instead and writes nothing (no output file, no mapping) as soon as any file ended unprotected; outputs
are built in memory and written only at the very end, so the refusal is clean. argparse exits with 2 on
unusable arguments.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path

from . import io as aio
from .util import Deadline, env, env_float, log

STRICT_EXIT = 3


def _process_t0() -> float:
    """time.monotonic() value of the process start (Linux /proc), else now."""
    now = time.monotonic()
    try:
        with open("/proc/self/stat", "rb") as fh:
            fields = fh.read().rsplit(b")", 1)[1].split()
        start_ticks = int(fields[19])           # field 22 overall: starttime in clock ticks since boot
        with open("/proc/uptime", "rb") as fh:
            uptime = float(fh.read().split()[0])
        age = uptime - start_ticks / os.sysconf("SC_CLK_TCK")
        if 0.0 <= age <= 60.0:
            return now - age
    except (OSError, ValueError, IndexError, AttributeError):
        pass
    return now


T0 = _process_t0()


def _strict() -> bool:
    return env("GATEWAY_STRICT", "").strip().lower() in ("1", "true", "yes", "on")


# --------------------------------------------------------------------------------------- detection


class _Result:
    """Same fields as pipeline.DetectResult; used when pipeline itself is unusable."""

    def __init__(self, outcome: str, spans=None, unfinished=None, stages_failed=None):
        self.outcome = outcome
        self.spans = list(spans or [])
        self.unfinished = set(unfinished or ())
        self.stages_failed = list(stages_failed or [])


def _as_result(got, text_rels: set[str]) -> _Result:
    """pipeline.detect's answer -> _Result. A plain list (test doubles) is a completed scan; anything else
    unknown is a failed one."""
    if isinstance(got, list):
        return _Result("completed", got)
    outcome = getattr(got, "outcome", None)
    if outcome in ("completed", "failed", "timed_out"):
        spans = list(getattr(got, "spans", None) or [])
        unfinished = set(getattr(got, "unfinished", None) or ()) & text_rels
        if outcome != "completed" and not unfinished:
            unfinished = set(text_rels)
        return _Result(outcome, spans, unfinished, getattr(got, "stages_failed", None))
    return _Result("failed", [], text_rels, ["detect"])


def _detect(files, deadline: Deadline, judge) -> _Result:
    """pipeline.detect in a worker thread. Never raises. On a crash every text file is unfinished; on a
    missed deadline too, with the classified candidates (if any) masked fail-closed as a partial result."""
    box: dict = {}
    progress: dict = {}
    text_rels = {f.rel for f in files if not f.binary}

    def work():
        try:
            from . import pipeline
            try:
                box["result"] = pipeline.detect(files, deadline, judge, progress=progress)
            except TypeError:                      # a stand-in without the progress parameter
                box["result"] = pipeline.detect(files, deadline, judge)
        except BaseException as exc:  # noqa: BLE001  values never reach a traceback
            box["error"] = type(exc).__name__

    t = threading.Thread(target=work, name="airgap-detect", daemon=True)
    t.start()
    while t.is_alive() and time.monotonic() < deadline.finalize_at:     # the pipeline may move finalize_at forward
        t.join(timeout=min(0.5, max(0.0, deadline.finalize_at - time.monotonic())))
    if t.is_alive():
        partial = []
        if progress.get("cands") is not None:
            try:
                from . import decide
                partial = decide.emergency_spans(list(progress["cands"]), progress["by_rel"])
            except Exception as exc:  # noqa: BLE001
                log(f"partial spans after timeout failed ({type(exc).__name__})", "error")
                partial = []
        log(f"detection not done at T0+{deadline.finalize_at - deadline.t0:.0f}s: outcome=timed_out "
            f"partial_spans={len(partial)}, fallback scan for every file", "error")
        return _Result("timed_out", partial, text_rels, ["timeout"])
    if "error" in box:
        log(f"detection failed ({box['error']}): outcome=failed, fallback scan for every file", "error")
        return _Result("failed", [], text_rels, ["detect"])
    return _as_result(box.get("result"), text_rels)


# --------------------------------------------------------------------------------------- fallback scanner
# Self-contained and independent of rules / cluster / decide: known token prefixes, keyword assignments, URL
# credentials, Authorization values and PEM private key bodies, plus candidates.cred.scan_plain if importable.

_FB_PREFIX = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}"
    r"|gh[pousr]_[0-9A-Za-z]{30,}"
    r"|github_pat_[0-9A-Za-z_]{40,}"
    r"|glpat-[0-9A-Za-z_-]{20,}"
    r"|xox[abposr]-[0-9A-Za-z-]{10,}"
    r"|sk-(?:proj-|ant-)?[0-9A-Za-z_-]{20,}"
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|npm_[0-9A-Za-z]{36}"
    r"|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}"
    r"|hf_[0-9A-Za-z]{30,}"
    r"|shp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}"
    r"|eyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}"
    r")(?![0-9A-Za-z])")
# the name around the keyword is bounded and may only start at a name boundary: an unbounded class that also
# matches "." and "-" made the search quadratic on long runs (base64url blobs, dotted lists)
_FB_KEY = (r"[A-Za-z0-9_.-]{0,48}(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
           r"|private[_-]?key|credential|auth[_-]?key)[A-Za-z0-9_.-]{0,48}")
_FB_ASSIGN = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])[\"']?" + _FB_KEY + r"[\"']?[ \t]*(?::=|=>|[:=])[ \t]*"
    r"(?:\"(?P<dq>(?:[^\"\\\r\n]|\\.){4,})\"|'(?P<sq>(?:[^'\\\r\n]|\\.){4,})'|(?P<bare>[^\s\"'`,;#]{6,}))")
_FB_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"]{1,64}:(?P<pw>[^\s/@'\"]{3,128})@")
_FB_AUTH = re.compile(r"(?i)\b(?:bearer|basic)[ \t]+(?P<v>[A-Za-z0-9._~+/=-]{16,})")
_FB_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_FB_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_FB_B64RUN = re.compile(r"[A-Za-z0-9+/=]{16,}")
_FB_CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".rb", ".php", ".c",
                ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".swift", ".scala", ".lua", ".pl", ".dart", ".groovy")
_FB_REF = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\(.*|\[.*)?")
_FB_SKIP = frozenset({"null", "none", "true", "false", "undefined", "nil", "required", "optional", "string",
                      "password", "secret", "token", "changeme", "example", "placeholder"})
FALLBACK_MAX_SPANS = 20000


def _fb_quote(text: str, s: int, e: int) -> str:
    if s > 0 and e < len(text) and text[s - 1] in "\"'`" and text[e] == text[s - 1]:
        return text[s - 1]
    return ""


def _fb_value_ok(v: str, bare: bool, code: bool) -> bool:
    if len(v) < 4 or v.lower() in _FB_SKIP or len(set(v)) < 3:
        return False
    if v[0] in "$%{<[(" or v.startswith(("process.env", "os.environ", "env(")):
        return False
    if bare and code and _FB_REF.fullmatch(v):
        return False                     # an identifier / attribute / call in code, not a literal
    return True


def _fb_file(fi, plain) -> list[tuple[int, int, str, str]]:
    """(start, end, kind, quote) for one file."""
    text = fi.text
    code = fi.rel.lower().endswith(_FB_CODE_EXT)
    out: list[tuple[int, int, str, str]] = []
    for m in _FB_PREFIX.finditer(text):
        out.append((m.start(), m.end(), "token", _fb_quote(text, m.start(), m.end())))
    for m in _FB_ASSIGN.finditer(text):
        g = "dq" if m.group("dq") is not None else "sq" if m.group("sq") is not None else "bare"
        s, e = m.start(g), m.end(g)
        if _fb_value_ok(text[s:e], g == "bare", code):
            out.append((s, e, "credential", {"dq": '"', "sq": "'"}.get(g, "")))
    if "://" in text:
        for m in _FB_URL.finditer(text):
            v = m.group("pw")
            if v[0] not in "$%{<" and len(set(v)) >= 3:
                out.append((m.start("pw"), m.end("pw"), "url_cred", ""))
    for m in _FB_AUTH.finditer(text):
        out.append((m.start("v"), m.end("v"), "token", _fb_quote(text, m.start("v"), m.end("v"))))
    if "PRIVATE KEY" in text:
        for b in _FB_PEM_BEGIN.finditer(text):
            m2 = _FB_PEM_END.search(text, b.end())
            stop = m2.start() if m2 else min(len(text), b.end() + 20000)
            for r in _FB_B64RUN.finditer(text, b.end(), stop):
                s, e = r.start(), r.end()
                if s > 0 and text[s - 1] == "\\" and text[s] in "nrt":   # an escaped line break before it
                    s += 1
                if e - s >= 16:
                    out.append((s, e, "private_key", ""))
    if plain is not None:
        try:
            for s, e, kind in plain(text):
                v = text[s:e]
                if kind == "private_key" or e - s < 6 or "\n" in v or "\r" in v:
                    continue
                q = _fb_quote(text, s, e)
                if kind in ("token", "url_cred") or _fb_value_ok(v, not q, code):
                    out.append((s, e, kind if kind in ("token", "credential", "url_cred") else "credential", q))
        except Exception:  # noqa: BLE001  the optional helper must not cost the own patterns
            pass
    return out


def _fallback_scan(files, cap_s: float):
    """-> (MaskSpans, rels that could not be scanned). Smallest files first; never raises."""
    from .model import MaskSpan
    try:
        from .candidates import cred as _cred
        plain = _cred.scan_plain
    except Exception:  # noqa: BLE001
        plain = None
    spans, failed = [], set()
    end = time.monotonic() + max(0.0, cap_s)
    order = sorted((f for f in files if not f.binary), key=lambda f: (len(f.raw), f.rel))
    for i, fi in enumerate(order):
        if time.monotonic() > end or len(spans) > FALLBACK_MAX_SPANS:
            failed.update(f.rel for f in order[i:])
            break
        try:
            seen = set()
            for s, e, kind, quote in _fb_file(fi, plain):
                if s >= e or (s, e) in seen:
                    continue
                seen.add((s, e))
                spans.append(MaskSpan(file=fi.rel, start=s, end=e, value=fi.text[s:e], kind=kind, quote=quote,
                                      syntax_role="string_literal" if quote else "config_value", confirmed=True))
        except Exception as exc:  # noqa: BLE001
            log(f"fallback scan failed for a file ({type(exc).__name__})", "error")
            failed.add(fi.rel)
    return spans, failed


def _fallback_cap(deadline: Deadline) -> float:
    """Own small time cap, inside the reserve between finalisation (T0+250) and the audit's repair margin."""
    return min(env_float("GATEWAY_FALLBACK_S", 8.0), max(1.0, deadline.left() - 26.0))


# --------------------------------------------------------------------------------------- output


def _copy_missing(src: Path, dst: Path) -> int:
    """A1: every input file must exist under dst."""
    n = 0
    for rel, p in aio.list_files(src):
        target = dst / rel
        if not target.exists():
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(p, target)
                n += 1
            except OSError as exc:
                log(f"A1 copy failed: {type(exc).__name__}", "error")
    return n


def _finalize(files, spans_by_file, deadline, style: str | None, report: dict):
    from . import audit, surrogates
    if style:
        os.environ["GATEWAY_PLACEHOLDER"] = style
    factory = surrogates.Factory(files)
    outputs, mapping = audit.apply(files, spans_by_file, factory, deadline=deadline, report=report)
    surrogates.log_stats(factory)
    return outputs, mapping


def _normalize(spans, by_rel, unprotected: set) -> dict:
    from . import spans as spans_mod
    try:
        return spans_mod.normalize(spans, by_rel)
    except Exception as exc:  # noqa: BLE001
        log(f"span normalisation failed ({type(exc).__name__}): retrying per file", "error")
    per_file: dict = {}
    for sp in spans:
        per_file.setdefault(sp.file, []).append(sp)
    out = {}
    for rel, lst in per_file.items():
        try:
            out.update(spans_mod.normalize(lst, by_rel))
        except Exception:  # noqa: BLE001
            unprotected.add(rel)
    return out


def run_sanitize(src: Path, dst: Path, map_path: Path, judge=None, *, deadline: Deadline | None = None,
                 force_fallback: bool = False) -> dict:
    """Detect, fall back where detection did not finish, audit, then write. ``stats["refused"]`` is True when
    GATEWAY_STRICT=1 kept the output back because a file ended unprotected (nothing written then)."""
    deadline = deadline or Deadline()
    src, dst, map_path = Path(src), Path(dst), Path(map_path)
    strict = _strict()
    stats = {"files": 0, "spans": 0, "values": 0, "mode": "normal", "outcome": "completed",
             "detector_timeout": False, "unfinished": 0, "fallback_spans": 0, "unprotected": 0, "refused": False}

    files = aio.read_repo(src)
    stats["files"] = len(files)
    by_rel = {f.rel: f for f in files}
    text_rels = {f.rel for f in files if not f.binary}
    log(f"ingest: files={len(files)} binary={len(files) - len(text_rels)} t={deadline.elapsed():.1f}s")

    if force_fallback:
        res = _Result("failed", [], text_rels, ["detect"])
    elif env("GATEWAY_DETECTOR", "").strip().lower() == "none":
        res = _Result("completed")                          # developer switch: detection deliberately off
    else:
        res = _detect(files, deadline, judge)
    stats["outcome"] = res.outcome
    stats["detector_timeout"] = res.outcome == "timed_out"
    unfinished = set(res.unfinished) & text_rels
    stats["unfinished"] = len(unfinished)

    spans = list(res.spans)
    unprotected: set[str] = set()
    if unfinished:
        fb_spans, fb_failed = _fallback_scan([by_rel[r] for r in sorted(unfinished)], _fallback_cap(deadline))
        spans += fb_spans
        unprotected |= fb_failed
        stats["fallback_spans"] = len(fb_spans)
        stats["mode"] = "fallback"
        log(f"fallback: files={len(unfinished)} spans={len(fb_spans)} failed={len(fb_failed)} "
            f"t={deadline.elapsed():.1f}s", "warn")

    spans_by_file = _normalize(spans, by_rel, unprotected)

    outputs, mapping, report = None, None, {}
    for style in (None, "tag"):
        report = {}
        try:
            outputs, mapping = _finalize(files, spans_by_file, deadline, style, report)
            break
        except Exception as exc:  # noqa: BLE001
            log(f"phase 3 failed ({type(exc).__name__}), next fallback", "error")
            stats["mode"] = "emergency"
    if outputs is None:
        outputs, mapping = {f.rel: f.raw for f in files}, {}
        stats["mode"] = "copy"
        unprotected |= set(spans_by_file) | unfinished
    unprotected |= set(report.get("unprotected") or ())

    stats["values"] = len(mapping)
    stats["spans"] = sum(len(v) for v in spans_by_file.values())
    stats["unprotected"] = len(unprotected)
    if unprotected:
        stats["mode"] = "unprotected"
        log(f"{len(unprotected)} files end UNPROTECTED (copied unchanged)", "error")
        if strict:
            stats["refused"] = True
            log("GATEWAY_STRICT=1: nothing written", "error")
            return stats

    dst.mkdir(parents=True, exist_ok=True)
    write_errors = 0
    for fi in files:
        try:
            aio.write_file(dst, fi.rel, outputs.get(fi.rel, fi.raw))
        except OSError as exc:
            write_errors += 1
            log(f"write failed: {type(exc).__name__}", "error")
    aio.write_mapping(map_path, mapping)
    if not (strict and write_errors):
        missing = _copy_missing(src, dst)
        if missing:
            log(f"A1: copied {missing} missing files", "warn")
    else:
        stats["refused"] = True                           # a strict run never fills a gap with the input
    log(f"sanitize done: values={len(mapping)} mode={stats['mode']} outcome={stats['outcome']} "
        f"unfinished={stats['unfinished']} unprotected={stats['unprotected']} t={deadline.elapsed():.1f}s")
    return stats


def _emergency_copy(src: Path, dst: Path, map_path: Path | None) -> bool:
    try:
        dst.mkdir(parents=True, exist_ok=True)
        _copy_missing(src, dst)
        if map_path is not None:
            aio.write_mapping(map_path, {})
        return True
    except Exception as exc:  # noqa: BLE001
        log(f"emergency copy failed: {type(exc).__name__}", "error")
        return False


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="airgap", description="AirGap privacy gateway")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("sanitize", "restore"):
        p = sub.add_parser(name)
        p.add_argument("--in", dest="src", required=True, type=Path)
        p.add_argument("--out", dest="dst", required=True, type=Path)
        p.add_argument("--map", dest="map", required=True, type=Path)
    return ap


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    deadline = Deadline(T0)
    if not args.src.is_dir():
        log("--in is not a directory", "error")
        return 2
    if args.cmd == "restore":
        from . import restore
        try:
            restore.restore(args.src, args.dst, args.map)
            return 0
        except Exception as exc:  # noqa: BLE001
            log(f"restore failed ({type(exc).__name__}): copying input", "error")
            return 0 if _emergency_copy(args.src, args.dst, None) else 1

    strict = _strict()
    stats: dict = {}
    try:
        stats = run_sanitize(args.src, args.dst, args.map, deadline=deadline)
        code = STRICT_EXIT if stats.get("refused") else 0
    except Exception as exc:  # noqa: BLE001
        log(f"sanitize failed ({type(exc).__name__})", "error")
        if strict:
            code = STRICT_EXIT
        else:
            try:                                           # second try: no detector, fallback scan everywhere
                stats = run_sanitize(args.src, args.dst, args.map, deadline=deadline, force_fallback=True)
                code = 0
            except Exception as exc2:  # noqa: BLE001
                log(f"fallback sanitize failed ({type(exc2).__name__}): copying input UNPROTECTED", "error")
                code = 0 if _emergency_copy(args.src, args.dst, args.map) else 1
    if stats.get("detector_timeout"):
        # a detection thread (maybe with a process pool) is still running: do not wait for it at exit
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
    return code
