"""Show samples of one cause from an attrib.py --json file (folds A-C only).

    .venv/bin/python dev/eval/attrib_show.py results/attrib.json <kind|*> <cause-prefix> [n] [--by field]
"""
import json, sys, random
from collections import Counter
ev = json.load(open(sys.argv[1]))
kind, pref = sys.argv[2], sys.argv[3]
n = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4].isdigit() else 30
by = sys.argv[sys.argv.index("--by") + 1] if "--by" in sys.argv else ""
sel = [e for e in ev if (kind == "*" or e[1] == kind) and e[3].startswith(pref)]
print(len(sel), "events", sum(e[2] for e in sel), "weight")
if by:
    c = Counter(str(e[4].get(by)) if by in e[4] else e[3] for e in sel)
    for k, v in c.most_common(n):
        print(f"{v:6}  {k}")
    sys.exit()
random.Random(1).shuffle(sel)
for e in sel[:n]:
    d = e[4]
    print(e[1], e[3][:70], "|", d.get("repo"), d.get("file"), d.get("line"), "|", d.get("cat", ""), d.get("mut", ""),
          "| cand=", repr(d.get("cand", ""))[:60], "| ", repr(d.get("form") or d.get("val") or d.get("text") or "")[:100])
    if d.get("ctx") is not None:
        print("      ", d.get("ident"), d.get("sem"), d.get("role"), d.get("fmt"), d.get("frole"), d.get("alpha"), d.get("flags"), d.get("gens"), d.get("kind"), d.get("ev"))
        print("       >", d.get("ctx")[:160])
