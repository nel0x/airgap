"""Aggregate a score.py report per fold with the scorer's own aggregate()."""
import json, sys, hashlib
sys.path.insert(0, "/Users/nhristov/hackatum26-2/hackatum26/organizers")
import score
def fold(r): return "ABCD"[int(hashlib.sha1(r.encode()).hexdigest(), 16) % 4]
for path in sys.argv[1:]:
    repos = json.load(open(path))["repos"]
    for name, sel in (("all", "ABCD"), ("ABC", "ABC"), ("D", "D")):
        sub = [r for r in repos if fold(r["repo"]) in sel]
        if not sub: continue
        a = score.aggregate(sub)
        print(f"{path.split('/')[-1]:24} {name:4} n={len(sub):3} score={a['score']:6} recall={a['recall_weighted']:.4f} precision={a['decoy_precision']:.4f} integrity={a['integrity']} failed={len(a['failed_repos'])}")
