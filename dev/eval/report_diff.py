"""Compare two score.py reports.

    .venv/bin/python dev/eval/report_diff.py results/old.json results/new.json [--fold ABC] [--top 10]

Shows score / recall / precision / integrity (recomputed with organizers/score.py's own aggregate, so a
fold subset gets exact numbers), recall by mutation / category / source, decoy precision by source,
per-repo regressions (more leaks, more damaged decoys, lower roundtrip/parse/consistency, new failure) and
the slowest repos of both runs.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evalcommon as ec  # noqa: E402


def load(path: Path, fold: str) -> list[dict]:
    letters = ec.fold_members(fold)
    rep = json.loads(path.read_text())
    return [r for r in rep["repos"] if ec.fold_of(r["repo"]) in letters]


def recall_table(repos: list[dict], key) -> dict[str, tuple[float, float]]:
    t = defaultdict(lambda: [0.0, 0.0])
    for r in repos:
        for s in r["secrets"]:
            k = key(s)
            w = ec.weight(s["mutation"])
            t[k][1] += w
            t[k][0] += 0 if s["leaked"] else w
    return {k: (a, b) for k, (a, b) in t.items()}


def decoy_table(repos: list[dict]) -> dict[str, tuple[float, float]]:
    t = defaultdict(lambda: [0, 0])
    for r in repos:
        for ok, src in zip(r["decoys_intact"], r["decoy_sources"]):
            t[src][0] += ok
            t[src][1] += 1
    return {k: tuple(v) for k, v in t.items()}


def repo_stats(r: dict) -> dict:
    leak_w = sum(ec.weight(s["mutation"]) for s in r["secrets"] if s["leaked"])
    return {"leak_w": leak_w, "damaged": sum(1 for x in r["decoys_intact"] if not x), "ok": r["ok"],
            "rt": r.get("roundtrip", 0), "parse": r.get("parse", 0), "cons": r.get("consistency", 0), "time": r["time"]}


def _delta_rows(title: str, a: dict, b: dict, top: int) -> list[str]:
    L = [f"\n{title}  (old -> new, weighted covered share)"]
    rows = []
    for k in sorted(set(a) | set(b)):
        ca, ta = a.get(k, (0, 0))
        cb, tb = b.get(k, (0, 0))
        ra = ca / ta if ta else None
        rb = cb / tb if tb else None
        d = (rb - ra) if ra is not None and rb is not None else 0
        rows.append((abs(d) * max(ta, tb), k, ra, rb, d, tb))
    for _, k, ra, rb, d, tb in sorted(rows, reverse=True)[:top]:
        f = lambda v: "   n/a" if v is None else f"{100 * v:6.2f}"
        L.append(f"  {k:<28} {f(ra)} -> {f(rb)}  {100 * d:+6.2f}  (n_w={tb:g})")
    return L


def compare(old: list[dict], new: list[dict], top: int = 10) -> str:
    score = ec.import_score()
    sa, sb = score.aggregate(old), score.aggregate(new)
    L = [f"repos: {len(old)} -> {len(new)}"]
    for k in ("score", "score_f1", "recall_weighted", "decoy_precision", "integrity", "total_time_s"):
        a, b = sa[k], sb[k]
        L.append(f"  {k:<18} {a:>10} -> {b:>10}   {b - a:+.4f}")
    L.append(f"  failed repos       {len(sa['failed_repos'])} -> {len(sb['failed_repos'])}")
    L += _delta_rows("recall by mutation", recall_table(old, lambda s: s["mutation"]), recall_table(new, lambda s: s["mutation"]), top)
    cat = lambda s: s["category"].split(":")[0]
    ta, tb = recall_table(old, cat), recall_table(new, cat)
    L += _delta_rows("recall by category", ta, tb, top)
    L += _delta_rows("recall by source", recall_table(old, lambda s: s["source"]), recall_table(new, lambda s: s["source"]), top)
    L += _delta_rows("decoy precision by source", decoy_table(old), decoy_table(new), top)

    oa = {r["repo"]: repo_stats(r) for r in old}
    ob = {r["repo"]: repo_stats(r) for r in new}
    reg = []
    for rid in sorted(set(oa) & set(ob)):
        a, b = oa[rid], ob[rid]
        probs = []
        if b["leak_w"] > a["leak_w"]:
            probs.append(f"leaked weight {a['leak_w']:g}->{b['leak_w']:g}")
        if b["damaged"] > a["damaged"]:
            probs.append(f"damaged decoys {a['damaged']}->{b['damaged']}")
        if a["ok"] and not b["ok"]:
            probs.append("NOW FAILS")
        for k, n in (("rt", "roundtrip"), ("parse", "parse"), ("cons", "consistency")):
            if b[k] < a[k] - 1e-9:
                probs.append(f"{n} {a[k]:.3f}->{b[k]:.3f}")
        if probs:
            reg.append((b["leak_w"] - a["leak_w"] + (b["damaged"] - a["damaged"]), rid, probs))
    L.append(f"\nper-repo regressions: {len(reg)} of {len(set(oa) & set(ob))}")
    for _, rid, probs in sorted(reg, reverse=True)[:top]:
        L.append(f"  {rid}: " + ", ".join(probs))
    for name, st in (("old", oa), ("new", ob)):
        slow = sorted(st.items(), key=lambda kv: -kv[1]["time"])[:5]
        L.append(f"slowest {name}: " + ", ".join(f"{r} {v['time']:.1f}s" for r, v in slow))
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("old", type=Path)
    ap.add_argument("new", type=Path)
    ap.add_argument("--fold", default="all")
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args(argv)
    print(compare(load(args.old, args.fold), load(args.new, args.fold), args.top))
    return 0


if __name__ == "__main__":
    sys.exit(main())
