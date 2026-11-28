#!/usr/bin/env python3
"""Oracle gateway for organizers/score.py: the AirGap pipeline with Mellum replaced by the labels.

    ORACLE_LABELS=bench/dev .venv/bin/python organizers/score.py --bench bench/dev --jobs 8 \\
        --gateway ".venv/bin/python dev/oracle/oracle_gateway.py"

sanitize: airgap.cli.run_sanitize(src, dst, map, judge=oracle) where the judge answers each cluster from the
labels of the repo being processed (labels file: $ORACLE_LABELS/<repo id>.labels.json, repo id = name of
--in). A cluster is SECRET when one of its representatives overlaps a labelled secret form on its line,
else SAFE. restore is passed through to airgap. This measures the upper bound of the pipeline without
spending a single Mellum token. Development only: never part of the image, never reads MELLUM_KEY.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gateway"))


class LabelIndex:
    """secret forms per file, as (line_lo, line_hi, pieces); pieces = non-empty stripped lines of a form."""

    def __init__(self, labels: dict):
        self.by_file: dict[str, list[tuple[int, int, list[str]]]] = {}
        for s in labels.get("secrets", []):
            lo = s["line"]
            hi = s.get("line_end", lo)
            for form in s["forms"]:
                pieces = [p.strip() for p in form.replace("\r", "").split("\n") if p.strip()]
                if pieces:
                    self.by_file.setdefault(s["file"], []).append((lo, hi, pieces))

    def overlaps(self, file: str, line: int, line_text: str, start: int, end: int) -> bool:
        """Does the in-line span [start, end) overlap an occurrence of a labelled form on this line?"""
        for lo, hi, pieces in self.by_file.get(file, ()):
            if not lo <= line <= hi:
                continue
            for piece in pieces:
                p = line_text.find(piece)
                while p >= 0:
                    if p < end and start < p + len(piece):
                        return True
                    p = line_text.find(piece, p + 1)
        return False


def make_judge(labels: dict):
    index = LabelIndex(labels)

    def judge(clusters, cands, files, profile):
        by_id = {c.id: c for c in cands}
        out = {}
        for cl in clusters:
            verdict = "SAFE"
            for cid in cl.representatives:
                c = by_id.get(cid)
                fi = files.get(c.file) if c else None
                if c is None or fi is None:
                    continue
                line = fi.line_of(c.start)
                ls, _ = fi.line_span(line)
                if index.overlaps(c.file, line, fi.line_text(line), c.start - ls, c.end - ls):
                    verdict = "SECRET"
                    break
            out[cl.key] = verdict
        return out

    return judge


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sanitize", "restore"])
    ap.add_argument("--in", dest="src", required=True)
    ap.add_argument("--out", dest="dst", required=True)
    ap.add_argument("--map", dest="map", required=True)
    args = ap.parse_args(argv)
    try:
        from airgap import cli
    except Exception as exc:  # noqa: BLE001
        print(f"oracle: cannot import airgap.cli ({type(exc).__name__})", file=sys.stderr)
        return 2
    if args.cmd == "restore":
        return int(cli.main(["restore", "--in", args.src, "--out", args.dst, "--map", args.map]) or 0)
    labels_dir = os.environ.get("ORACLE_LABELS")
    if not labels_dir:
        print("oracle: set ORACLE_LABELS to the directory with <repo id>.labels.json", file=sys.stderr)
        return 2
    repo_id = Path(args.src).resolve().name
    path = Path(labels_dir) / f"{repo_id}.labels.json"
    if not path.is_file():
        print(f"oracle: no labels for repo {repo_id}", file=sys.stderr)
        return 2
    judge = make_judge(json.loads(path.read_text(encoding="utf-8")))
    cli.run_sanitize(Path(args.src), Path(args.dst), Path(args.map), judge=judge)
    return 0


if __name__ == "__main__":
    sys.exit(main())
