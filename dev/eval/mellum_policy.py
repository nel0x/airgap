"""mellum_policy.py <mbench.json> [variant] : per class, the cost of asking Mellum2 vs masking vs keeping (cost = K*weight + damage)."""
import json, sys
from collections import defaultdict
d = json.load(open(sys.argv[1])); var = sys.argv[2] if len(sys.argv) > 2 else list(d["rows"])[0]
K = 1.7
rows = d["rows"][var]
def tab(folds, top=40, show=True):
    by = defaultdict(lambda: dict(n=0, w=0.0, dm=0, wl=0.0, dl=0, ns=0))
    for r in rows:
        if r["fold"] not in folds: continue
        b = by[r["sig"]]; b["n"] += 1
        sec = r["truth"] == "SECRET"; said = r["got"] != "SAFE"
        if sec:
            b["w"] += r["w_sec"]; b["ns"] += 1
            if not said: b["wl"] += r["w_sec"]
        else:
            b["dm"] += r["n_dmg"]
            if said: b["dl"] += r["n_dmg"]
    tot = dict(ask=0.0, mask=0.0, keep=0.0, best=0.0)
    out = []
    for sig, b in by.items():
        ask = K * b["wl"] + b["dl"]; mask = b["dm"]; keep = K * b["w"]
        best = min(("ask", ask), ("mask", mask), ("keep", keep), key=lambda x: x[1])
        tot["ask"] += ask; tot["mask"] += mask; tot["keep"] += keep; tot["best"] += best[1]
        out.append((ask - best[1], sig, b, ask, mask, keep, best[0]))
    if show:
        print(f"[{folds}] cost if every class is asked={tot['ask']:.0f} masked={tot['mask']:.0f} kept={tot['keep']:.0f} best-per-class={tot['best']:.0f}")
        print(f"   {'n':>4} {'sec':>4} {'w':>5} {'dmg':>5} | {'ask':>6} {'mask':>6} {'keep':>6}  best  gain  class")
        for gain, sig, b, ask, mask, keep, best in sorted(out, key=lambda x: -x[0])[:top]:
            print(f"   {b['n']:4} {b['ns']:4} {b['w']:5.0f} {b['dm']:5} | {ask:6.0f} {mask:6.0f} {keep:6.0f}  {best:4} {gain:5.0f}  {sig[:80]}")
    return {sig: (best, gain) for gain, sig, b, ask, mask, keep, best in out}
a = tab("ABC", int(sys.argv[3]) if len(sys.argv) > 3 else 30)
dd = tab("D", 0, show=False)
print("\nclasses where A-C and D agree on a policy other than ask (gain A-C / gain D):")
for sig, (best, gain) in sorted(a.items(), key=lambda x: -x[1][1]):
    if best != "ask" and sig in dd and dd[sig][0] == best and gain >= 3:
        print(f"   {best:4} {gain:5.0f} / {dd[sig][1]:5.0f}  {sig[:90]}")
print("\nD only by policy (aggregate):")
tab("D", 14)
