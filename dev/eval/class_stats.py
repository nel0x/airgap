"""Tier-H candidates on folds A-C grouped by rule signature: how many are labelled secrets vs decoys vs unlabelled."""
import json, os, re, sys, hashlib
from collections import Counter, defaultdict
from multiprocessing import Pool
ROOT = "/Users/nhristov/hackatum26-2/hackatum26"
sys.path.insert(0, os.environ.get("AIRGAP_TREE", ROOT) + "/gateway")
os.environ["GATEWAY_LOG"] = "off"; os.environ.pop("MELLUM_KEY", None)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
CRED_LIKE = re.compile(r"(?i)(?:pass|pwd|secret|token|api[_-]?key|auth|credential|private[_-]?key|access[_-]?key|salt)\w*[\"']?\s*(?::=|=>|[:=])|://[^\s:/@]+:[^\s@/]+@|^[\s\"']*[A-Za-z0-9+/=]{40,}[\"',]*$")
TIER = sys.argv[1] if len(sys.argv) > 1 else "H"
CAL = os.environ.get("CAL", "")
ONLY = set(filter(None, os.environ.get("ONLY", "").split(",")))
DETAIL = set(filter(None, os.environ.get("DETAIL", "").split(",")))
# free-form selection and grouping: SEL / GROUP are python expressions over c (candidate), f (features),
# names (evidence names), cal (calibration class or ''), e.g. SEL='cal=="credential_password_form"' GROUP='c.generators'
SEL = os.environ.get("SEL", "")
GROUP = os.environ.get("GROUP", "")
SAMPLES = int(os.environ.get("SAMPLES", "0"))

def one(repo):
    from pathlib import Path
    from airgap import io, pipeline, profile, rules
    labels = json.load(open(f"{ROOT}/bench/dev/{repo}.labels.json"))
    synth = {s["file"] for s in labels["secrets"] if s.get("source") == "synthetic"}
    sec, dec = defaultdict(list), defaultdict(list)
    for s in labels["secrets"]:
        for ln in range(s["line"], s.get("line_end", s["line"]) + 1): sec[s["file"], ln].append(s)
    for d in labels["decoys"]: dec[d["file"], d["line"]].append(d.get("value") or d.get("whole_line") or "")
    files = io.read_repo(Path(f"{ROOT}/bench/dev/{repo}"))
    cands = pipeline.gather(files)
    rules.classify(cands, {f.rel: f for f in files}, profile.build(files))
    out = Counter()
    samples = defaultdict(list)
    for c in cands:
        cal = [r for r, _ in c.evidence if r.startswith("cal:")]
        if SEL:
            f = c.features or {}
            names = {r for r, _ in c.evidence}
            env = {"c": c, "f": f, "names": names, "cal": cal[0][4:] if cal else "", "re": re, "F": __import__("airgap.features", fromlist=["x"])}
            try:
                if not eval(SEL, env):
                    continue
                sig = (str(eval(GROUP, env)) if GROUP else "all", "", "")
            except Exception as exc:  # noqa: BLE001
                sig = ("error:" + type(exc).__name__, "", "")
        elif CAL:
            if not cal: continue
        elif c.tier != TIER: continue
        if not SEL:
            sig = (c.kind, c.syntax_role if c.syntax_role in ("comment", "prose") else "lit", "+".join(sorted(r for r, _ in c.evidence)))
        if CAL and not SEL:
            f = c.features; n = len(c.value)
            v = c.value
            cls = ("d" if any(ch.isdigit() for ch in v) else "") + ("l" if any(ch.islower() for ch in v) else "") + ("U" if any(ch.isupper() for ch in v) else "")
            sig = (cal[0], c.tier, (f"{f.get('alpha','?')}:{cls}" + ("/<12" if n < 12 else "/<20" if n < 20 else "/<33" if n < 33 else "/<65" if n < 65 else "/65+")
                   + f" {sig[1]} sem={f.get('sem')} id={'y' if c.identifier else 'n'} fmt={f.get('fmt')} role={f.get('role')} ev={sig[2]}") if CAL == "detail" else "")
            if ONLY and cal[0] not in ONLY: continue
        elif DETAIL and not SEL:
            if sig[2] not in DETAIL or sig[1] != "lit": continue
            f = c.features; n = len(c.value)
            sig = (sig[2], f.get("alpha", "?") + "/" + ("<12" if n < 12 else "<20" if n < 20 else "<33" if n < 33 else "<65" if n < 65 else "65+"),
                   f"sem={f.get('sem')} fmt={f.get('fmt')} role={f.get('role')} id={'y' if c.identifier else 'n'} shape={f.get('shape')}")
        hit = [s for s in sec.get((c.file, c.line), []) if any(f in c.value or c.value in f for f in s["forms"])]
        if hit: k = "secret2" if hit[0]["mutation"] != "none" else "secret1"
        elif any(c.value in d or d in c.value for d in dec.get((c.file, c.line), [])): k = "decoy"
        elif c.file in synth: k = "collat_synth"
        elif (c.file, c.line) in sec or (c.file, c.line) in dec or CRED_LIKE.search(c.line_text) or EMAIL.search(c.line_text): k = "free"
        else: k = "collat_cred"
        out[sig, k] += 1
        if SAMPLES and len(samples[sig, k]) < SAMPLES:
            samples[sig, k].append(f"{repo} {c.file}:{c.line} {c.value[:50]!r} | {(c.line_text or '').strip()[:110]}")
    return out, samples

if __name__ == "__main__":
    repos = [f[:-12] for f in os.listdir(ROOT + "/bench/dev") if f.endswith(".labels.json")]
    # FOLD=D: the holdout, counts only (no samples, no values, no locations)
    want = os.environ.get("FOLD", "ABC")
    repos = [r for r in repos if "ABCD"[int(hashlib.sha1(r.encode()).hexdigest(), 16) % 4] in want]
    if "D" in want:
        SAMPLES = 0
        os.environ["SAMPLES"] = "0"       # spawned workers re-read it
    tot = Counter()
    allsamples = defaultdict(list)
    with Pool(6) as p:
        for c, smp in p.imap_unordered(one, repos):
            tot.update(c)
            for k, v in smp.items():
                allsamples[k] += v
    groups = defaultdict(Counter)
    for (sig, k), n in tot.items(): groups[sig][k] += n
    print(f"tier {TIER}: {sum(tot.values())} candidates, {len(groups)} signatures")
    print(f"{'n':>6} {'sec2':>5} {'sec1':>5} {'decoy':>5} {'c_syn':>5} {'c_crd':>5} {'free':>5}  sec%  signature")
    for sig, c in sorted(groups.items(), key=lambda x: -sum(x[1].values()))[:int(sys.argv[2]) if len(sys.argv) > 2 else 45]:
        n = sum(c.values()); s = c["secret1"] + c["secret2"]
        print(f"{n:6} {c['secret2']:5} {c['secret1']:5} {c['decoy']:5} {c['collat_synth']:5} {c['collat_cred']:5} {c['free']:5}  {100 * s / n:4.0f}  {sig[0]}|{sig[1]}|{sig[2]}")
        for k in ("secret2", "secret1", "decoy", "collat_synth", "collat_cred"):
            for line in allsamples.get((sig, k), [])[:SAMPLES]:
                print(f"         {k:12} {line}")
