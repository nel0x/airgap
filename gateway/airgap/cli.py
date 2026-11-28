"""Command line: ``sanitize`` and ``restore`` (spec 10, 11).

Exit code 0 whenever output was written, also in emergency mode; argparse exits with 2 on unusable
arguments. Time is measured from process start (T0): detection must hand over by T0 + 250 s, otherwise the
run continues without its spans, and every later stage checks the same deadline.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import threading
import time
from pathlib import Path

from . import io as aio
from .util import Deadline, env, log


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


def _detect(files, deadline: Deadline, judge):
    """pipeline.detect in a worker thread; returns (spans, timed_out). Never raises."""
    box: dict = {}

    def work():
        try:
            from . import pipeline
            box["spans"] = pipeline.detect(files, deadline, judge)
        except BaseException as exc:  # noqa: BLE001  values never reach a traceback
            box["error"] = type(exc).__name__

    t = threading.Thread(target=work, name="airgap-detect", daemon=True)
    t.start()
    t.join(timeout=max(0.0, deadline.finalize_at - time.monotonic()))
    if t.is_alive():
        log(f"detection not done at T0+{deadline.finalize_at - deadline.t0:.0f}s: continuing without its spans",
            "error")
        return [], True
    if "error" in box:
        log(f"detection failed ({box['error']}): continuing without spans", "error")
        return [], False
    return list(box.get("spans") or []), False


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


def _finalize(files, spans_by_file, deadline, style: str | None):
    from . import audit, surrogates
    if style:
        os.environ["GATEWAY_PLACEHOLDER"] = style
    factory = surrogates.Factory(files)
    outputs, mapping = audit.apply(files, spans_by_file, factory, deadline=deadline)
    surrogates.log_stats(factory)
    return outputs, mapping


def run_sanitize(src: Path, dst: Path, map_path: Path, judge=None, *, deadline: Deadline | None = None) -> dict:
    deadline = deadline or Deadline()
    src, dst, map_path = Path(src), Path(dst), Path(map_path)
    dst.mkdir(parents=True, exist_ok=True)
    stats = {"files": 0, "spans": 0, "values": 0, "mode": "normal", "detector_timeout": False}

    files = aio.read_repo(src)
    stats["files"] = len(files)
    log(f"ingest: files={len(files)} binary={sum(f.binary for f in files)} t={deadline.elapsed():.1f}s")

    spans = []
    if env("GATEWAY_DETECTOR", "").strip().lower() != "none":
        spans, stats["detector_timeout"] = _detect(files, deadline, judge)
    by_rel = {f.rel: f for f in files}

    from . import spans as spans_mod
    try:
        spans_by_file = spans_mod.normalize(spans, by_rel)
    except Exception as exc:  # noqa: BLE001
        log(f"span normalisation failed ({type(exc).__name__})", "error")
        spans_by_file = {}

    outputs, mapping = None, None
    for style in (None, "tag"):
        try:
            outputs, mapping = _finalize(files, spans_by_file, deadline, style)
            break
        except Exception as exc:  # noqa: BLE001
            log(f"phase 3 failed ({type(exc).__name__}), next fallback", "error")
            stats["mode"] = "emergency"
    if outputs is None:
        outputs, mapping = {f.rel: f.raw for f in files}, {}
        stats["mode"] = "copy"

    for fi in files:
        try:
            aio.write_file(dst, fi.rel, outputs.get(fi.rel, fi.raw))
        except OSError as exc:
            log(f"write failed: {type(exc).__name__}", "error")
    aio.write_mapping(map_path, mapping)
    missing = _copy_missing(src, dst)
    if missing:
        log(f"A1: copied {missing} missing files", "warn")
    stats["values"] = len(mapping)
    stats["spans"] = sum(len(v) for v in spans_by_file.values())
    log(f"sanitize done: values={len(mapping)} mode={stats['mode']} t={deadline.elapsed():.1f}s")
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

    try:
        stats = run_sanitize(args.src, args.dst, args.map, deadline=deadline)
        code = 0
    except Exception as exc:  # noqa: BLE001
        log(f"sanitize failed ({type(exc).__name__}): emergency copy", "error")
        stats = {"detector_timeout": False}
        code = 0 if _emergency_copy(args.src, args.dst, args.map) else 1
    if stats.get("detector_timeout"):
        # a detection thread (maybe with a process pool) is still running: do not wait for it at exit
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
    return code
