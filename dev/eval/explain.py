"""explain.py <relname> [filter] <<< text : candidates with tier / evidence / features (invented inputs only).
The gateway tree comes from AIRGAP_TREE or the repo."""
import sys, os
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.environ.get("AIRGAP_TREE", ROOT) + "/gateway"); os.environ["GATEWAY_LOG"] = "off"
from airgap import io as aio, pipeline, profile, rules
def run(rel, text, show=None):
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {rel: fi}, profile.build([fi]))
    for c in cands:
        if show and show not in c.value: continue
        f = c.features or {}
        print(f"{c.tier} {c.verdict:9} {c.kind:10} {c.syntax_role:14} id={c.identifier!r:18} gens={','.join(sorted(c.generators)):9} v={c.value[:40]!r}")
        print("     ev=", c.evidence, "rule=", f.get("rule"), "sem=", f.get("sem"), "pts=", f.get("points"), {k: f[k] for k in ("random","gibberish","noisy","pw_shape","shape","alpha","prose","piece","fmt","role") if k in f})
if __name__ == "__main__":
    run(sys.argv[1], sys.stdin.read(), sys.argv[2] if len(sys.argv) > 2 else None)
