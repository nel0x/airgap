"""Fixed fold split of the dev repos: fold = sha1(repo_id) mod 4 -> A, B, C, D (spec 12.2).

Creates results/folds/{A,B,C,D,ABC}/ as directories of symlinks (repo dir + its .labels.json), so the
unmodified organizers/score.py can run on one fold:

    .venv/bin/python dev/eval/folds.py                 # (re)build the fold directories, print sizes
    .venv/bin/python dev/eval/folds.py --list A        # repo ids of fold A
    .venv/bin/python organizers/score.py --bench results/folds/A --gateway "..."
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evalcommon as ec  # noqa: E402

DIRS = ["A", "B", "C", "D", "ABC"]


def build(bench: Path, out: Path) -> dict[str, list[str]]:
    """Create the fold directories (replaced if present). Returns fold -> repo ids."""
    bench = bench.resolve()
    if out.exists():
        shutil.rmtree(out)
    result = {}
    for name in DIRS:
        d = out / name
        d.mkdir(parents=True)
        ids = ec.repos_in_fold(bench, name)
        for r in ids:
            os.symlink(bench / r, d / r)
            os.symlink(bench / f"{r}.labels.json", d / f"{r}.labels.json")
        result[name] = ids
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bench", type=Path, default=ec.BENCH)
    ap.add_argument("--out", type=Path, default=ec.RESULTS / "folds")
    ap.add_argument("--list", metavar="FOLD", help="print the repo ids of a fold and exit (no directories written)")
    args = ap.parse_args(argv)
    if args.list:
        print("\n".join(ec.repos_in_fold(args.bench, args.list)))
        return 0
    res = build(args.bench, args.out)
    for name, ids in res.items():
        print(f"{name}: {len(ids)} repos -> {args.out / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
