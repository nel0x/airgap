"""Group the failures of a score.py report into classes (spec 12.2 step 3).

    .venv/bin/python dev/eval/failures.py results/run.json --fold ABC [--top 12] [--locations 5]

Leaked secrets are grouped by mutation, category, file format, source and by mutation x category.
Damaged decoys by source (collateral = masked text that touches neither secret nor decoy; the report has no
location for those), decoy kind (value / whole_line) and file format. Locations (repo, file:line, never the
value) are printed only for folds A-C; for fold D / all only counts.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evalcommon as ec  # noqa: E402


def collect(report: dict, bench: Path, fold: str) -> dict:
    """Walk the report joined with the labels. Returns {'leaks': [...], 'damaged': [...], 'collateral': Counter, ...}."""
    letters = ec.fold_members(fold)
    leaks, damaged = [], []
    collateral = Counter()
    total_secrets = total_decoys = 0
    failed = []
    for r in report["repos"]:
        rid = r["repo"]
        if ec.fold_of(rid) not in letters:
            continue
        if not r.get("ok", True):
            failed.append(rid)
        labels = ec.load_labels(bench, rid)
        for lab, res in zip(labels["secrets"], r["secrets"]):
            total_secrets += 1
            if res["leaked"]:
                leaks.append({"repo": rid, "file": lab["file"], "line": lab["line"], "mutation": res["mutation"],
                              "category": res["category"].split(":")[0], "fmt": ec.fmt_of(lab["file"]),
                              "source": res["source"], "w": ec.weight(res["mutation"]),
                              "multiline": bool(lab.get("multiline"))})
        nlab = len(labels["decoys"])
        total_decoys += len(r["decoys_intact"])
        for i, (ok, src) in enumerate(zip(r["decoys_intact"], r["decoy_sources"])):
            if ok:
                continue
            if i < nlab:
                d = labels["decoys"][i]
                damaged.append({"repo": rid, "file": d["file"], "line": d["line"], "source": src,
                                "kind": "whole_line" if "whole_line" in d else "value", "fmt": ec.fmt_of(d["file"])})
            else:
                collateral[(src, rid)] += 1
    return {"leaks": leaks, "damaged": damaged, "collateral": collateral, "secrets": total_secrets,
            "decoys": total_decoys, "failed": failed}


def _table(title: str, counts: Counter, weights: dict | None, top: int, total: float) -> list[str]:
    L = [f"\n{title}"]
    for k, n in counts.most_common(top):
        w = weights[k] if weights else n
        L.append(f"  {n:>6}  {100 * w / total:5.1f}%  {k}" if total else f"  {n:>6}  {k}")
    return L


def render(data: dict, fold: str, top: int, locations: int) -> str:
    holdout = ec.is_holdout(fold)
    L = [f"fold {fold}: secrets={data['secrets']} leaked={len(data['leaks'])}  decoys+collateral={data['decoys']} "
         f"damaged={len(data['damaged'])} collateral={sum(data['collateral'].values())}"
         + ("   [holdout: counts only]" if holdout else "")]
    if data["failed"]:
        L.append(f"repos that FAILED (all secrets leaked, all decoys damaged): {len(data['failed'])}"
                 + ("" if holdout else " " + ", ".join(data["failed"][:10])))
    leaks = data["leaks"]
    tw = sum(x["w"] for x in leaks) or 1
    def group(keyfn):
        c, w = Counter(), defaultdict(float)
        for x in leaks:
            k = keyfn(x)
            c[k] += 1
            w[k] += x["w"]
        return c, w
    for title, fn in (("LEAKED by mutation (count, share of leaked weight)", lambda x: x["mutation"]),
                      ("LEAKED by category", lambda x: x["category"]),
                      ("LEAKED by file format", lambda x: x["fmt"]),
                      ("LEAKED by source", lambda x: x["source"]),
                      ("LEAKED by mutation x category (largest classes)", lambda x: f"{x['mutation']} / {x['category']}"),
                      ("LEAKED by mutation x format", lambda x: f"{x['mutation']} / {x['fmt']}")):
        c, w = group(fn)
        L += _table(title, c, w, top, tw)
    dm = data["damaged"]
    for title, fn in (("DAMAGED labelled decoys by source", lambda x: x["source"]),
                      ("DAMAGED labelled decoys by kind", lambda x: x["kind"]),
                      ("DAMAGED labelled decoys by file format", lambda x: x["fmt"])):
        c = Counter(fn(x) for x in dm)
        L += _table(title, c, None, top, len(dm))
    if data["collateral"]:
        c = Counter()
        for (src, _rid), n in data["collateral"].items():
            c[src] += n
        L += _table("COLLATERAL (masked text touching no label) by source", c, None, top, sum(c.values()))
        per_repo = Counter()
        for (_s, rid), n in data["collateral"].items():
            per_repo[rid] += n
        if not holdout:
            L += _table("COLLATERAL largest repos", per_repo, None, 5, sum(per_repo.values()))
    if locations and not holdout:
        L.append("\nLOCATIONS (repo file:line) of the largest leak classes")
        by_class: dict[str, list] = defaultdict(list)
        for x in leaks:
            by_class[f"{x['mutation']} / {x['category']}"].append(x)
        for k, xs in sorted(by_class.items(), key=lambda kv: -len(kv[1]))[:min(top, 6)]:
            L.append(f"  [{k}] {len(xs)}")
            for x in xs[:locations]:
                L.append(f"      {x['repo']} {x['file']}:{x['line']}")
        L.append("LOCATIONS of damaged decoys by source")
        by_src: dict[str, list] = defaultdict(list)
        for x in dm:
            by_src[x["source"]].append(x)
        for k, xs in sorted(by_src.items(), key=lambda kv: -len(kv[1]))[:3]:
            L.append(f"  [{k}] {len(xs)}")
            for x in xs[:locations]:
                L.append(f"      {x['repo']} {x['file']}:{x['line']} ({x['kind']})")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", type=Path)
    ap.add_argument("--bench", type=Path, default=ec.BENCH)
    ap.add_argument("--fold", default="ABC")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--locations", type=int, default=3, help="locations per class (folds A-C only)")
    args = ap.parse_args(argv)
    report = json.loads(args.report.read_text())
    print(render(collect(report, args.bench, args.fold), args.fold, args.top, args.locations))
    return 0


if __name__ == "__main__":
    sys.exit(main())
