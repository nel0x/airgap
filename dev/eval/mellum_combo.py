"""mellum_combo.py <mbench.json> : cost of single variants and of AND / OR / majority combinations (cost = 1.7*weight lost + damage)."""
import json, sys, itertools
from collections import defaultdict
d = json.load(open(sys.argv[1]))["rows"]; K = 1.7
names = list(d)
by = defaultdict(dict)
for v in names:
    for r in d[v]:
        by[r["repo"], r["key"]][v] = r
keys = [k for k, m in by.items() if len(m) == len(names)]
def cost(pick):
    wl = dl = 0
    for k in keys:
        r0 = next(iter(by[k].values()))
        said = pick({v: by[k][v]["got"] != "SAFE" for v in names})
        if r0["truth"] == "SECRET":
            if not said: wl += r0["w_sec"]
        elif said: dl += r0["n_dmg"]
    return wl, dl, K * wl + dl
print(f"clusters with all variants: {len(keys)}")
res = []
for v in names: res.append((cost(lambda g, v=v: g[v]), v))
for a, b in itertools.combinations(names, 2):
    res.append((cost(lambda g, a=a, b=b: g[a] and g[b]), f"{a} AND {b}"))
    res.append((cost(lambda g, a=a, b=b: g[a] or g[b]), f"{a} OR {b}"))
for tri in itertools.combinations(names, 3):
    res.append((cost(lambda g, t=tri: sum(g[x] for x in t) >= 2), "MAJ " + ",".join(tri)))
res.append((cost(lambda g: True), "mask all")); res.append((cost(lambda g: False), "keep all"))
for (wl, dl, c), name in sorted(res, key=lambda x: x[0][2])[:int(sys.argv[2]) if len(sys.argv) > 2 else 16]:
    print(f"  cost {c:6.0f}  weight lost {wl:5.0f}  damage {dl:5.0f}  {name}")
