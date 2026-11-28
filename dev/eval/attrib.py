"""Attribute the losses of the pipeline (with the label oracle or offline) to the step that caused them.

    .venv/bin/python dev/eval/attrib.py [--mode oracle|offline] [--fold ABC] [--top 40] [--json out.json]

Runs the AirGap pipeline in-process per repo (oracle judge = dev/oracle/oracle_gateway.py, or no judge with
tier H masked fail-closed), applies the spans with audit.apply, then re-implements the scorer's leak, decoy and
collateral checks and asks for every loss which candidate / step is responsible:

  leaks      no_candidate | kept:<stage>:<rule> | partial:<stage>:<rule> | other_occurrence | failed
  damage     <stage>:<rule> of the span(s) that changed the decoy / collateral segment
             stages: S (tier S after rules: hard rule, cal:<class>, points, homog, group),
             H (tier H, judged by the oracle / fail closed), prop (value / group propagation in decide),
             text (exact-occurrence propagation), audit (span only in the audited output)

Fold D is reported only in aggregate (spec 12.2). Locations and values are written to --json only for A-C.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GW = Path(os.environ.get("AIRGAP_TREE", ROOT))   # a frozen copy of the tree (gateway/ + dev/oracle/) for A/B runs
sys.path.insert(0, str(GW / "gateway"))
sys.path.insert(0, str(ROOT / "organizers"))
sys.path.insert(0, str(GW / "dev" / "oracle"))
os.environ["GATEWAY_LOG"] = "off"
os.environ.pop("MELLUM_KEY", None)
os.environ.setdefault("GATEWAY_SEED", "q")
BENCH = ROOT / "bench" / "dev"
MODE = "oracle"


def fold_of(r: str) -> str:
    return "ABCD"[int(hashlib.sha1(r.encode()).hexdigest(), 16) % 4]


def _stage(c, snap) -> str:
    """Where the candidate's final SECRET/SAFE came from."""
    tier0, src0, rule0 = snap
    if c.verdict_source == "propagation":
        return f"prop:{tier0}:{rule0}"
    if tier0 == "H":
        return f"H:{c.verdict_source}:{rule0}"
    if src0 == "cluster":
        return f"{tier0}:homog:{rule0}"
    if src0 == "propagation":
        return f"{tier0}:group:{rule0}"
    return f"{tier0}:{rule0}"


def _rule0(c) -> str:
    cal = [r for r, _ in c.evidence if r.startswith("cal:")]
    if cal:
        return cal[0].replace(":", "=")
    r = c.features.get("rule") if c.features else ""
    if r:
        return r
    return "pts[" + "+".join(sorted(r for r, _ in c.evidence)) + "]"


def _cinfo(c) -> dict:
    f = c.features or {}
    flags = "".join(k[0] for k in ("random", "gibberish", "noisy", "pw_shape") if f.get(k))
    return {"ident": f.get("ident_orig") or c.identifier, "sem": f.get("sem"), "role": c.syntax_role,
            "fmt": f.get("fmt"), "frole": f.get("role"), "alpha": f.get("alpha"), "flags": flags,
            "gens": ",".join(sorted(c.generators)), "kind": c.kind,
            "ev": "+".join(sorted(r for r, _ in c.evidence)), "ctx": (c.line_text or "").strip()[:160]}


def one(repo: str):
    from airgap import audit, cluster as cluster_mod, decide, io, pipeline, profile as profile_mod, rules, spans as spans_mod
    from airgap import surrogates
    import score
    labels = json.loads((BENCH / f"{repo}.labels.json").read_text())
    files = io.read_repo(BENCH / repo)
    by_rel = {f.rel: f for f in files}
    cands = pipeline.gather(files)
    prof = profile_mod.build(files) or None
    rules.classify(cands, by_rel, prof)
    snap = {c.id: (c.tier, c.verdict_source or "", _rule0(c)) for c in cands}
    hard = [c for c in cands if c.tier == "H"]
    clusters = cluster_mod.build(hard, by_rel)
    verdicts = {}
    if MODE == "oracle":
        from oracle_gateway import make_judge
        verdicts = make_judge(labels)(clusters, cands, by_rel, prof)
    raw_spans = decide.finalize(cands, clusters, verdicts, [], by_rel, prof)
    # provenance of every raw span
    cand_at = defaultdict(list)
    for c in cands:
        if c.verdict == "SECRET":
            for sp in decide._spans_for(c, by_rel):
                cand_at[(sp.file, sp.start, sp.end)].append(c)
    prov = defaultdict(list)       # file -> [(s, e, label, cand)]
    by_value = {}
    for c in sorted(cands, key=lambda c: c.verdict_source == "propagation"):
        if c.verdict == "SECRET" and c.verdict_source != "fail_closed":
            by_value.setdefault(c.value, c)
            if c.encoding and c.decoded:
                by_value.setdefault(c.decoded, c)
    for sp in raw_spans:
        cs = cand_at.get((sp.file, sp.start, sp.end))
        if cs:
            c = cs[0]
            prov[sp.file].append((sp.start, sp.end, _stage(c, snap[c.id]), c))
        else:
            src = by_value.get(sp.value)
            prov[sp.file].append((sp.start, sp.end, "text:" + (_stage(src, snap[src.id]) if src else "?"), src))
    sbf = spans_mod.normalize(raw_spans, by_rel)
    factory = surrogates.Factory(files)
    outputs, _mapping = audit.apply(files, sbf, factory)
    out_text = {rel: io.decode(b) if isinstance(b, (bytes, bytearray)) else b for rel, b in outputs.items()}

    def blame(rel, ls, le, lo=None, hi=None):
        """labels of spans on [ls, le) (optionally overlapping [lo, hi))."""
        res = []
        for s, e, lab, c in prov.get(rel, ()):
            if s < le and ls < e and (lo is None or (s < hi and lo < e)):
                res.append((lab, c))
        return res

    def line_bounds(fi, ln):
        if not fi.line_starts or ln > len(fi.line_starts):
            return None
        return fi.line_span(ln)

    ev = []        # (kind, weight, cause, detail)
    # ---- leaks
    for s in labels["secrets"]:
        rel = s["file"]
        w = score.weight(s["mutation"])
        fi = by_rel.get(rel)
        if fi is None:
            continue
        text = out_text.get(rel, fi.text)
        background = fi.text
        for form in sorted(s["forms"], key=len, reverse=True):
            background = background.replace(form, "\0")
        if not any(score.leaked(f, text, background) for f in s["forms"]):
            continue
        lo, hi = s["line"], s.get("line_end", s["line"])
        olines = text.split("\n")
        local = "\n".join(olines[lo - 1:hi])
        cause, cdet, extra = "other_occurrence", "", {}
        if any(score.leaked(f, local, background) for f in s["forms"]):
            # candidates on the labelled lines that overlap a form occurrence
            best = None
            for ln in range(lo, hi + 1):
                b = line_bounds(fi, ln)
                if not b:
                    continue
                lt = fi.text[b[0]:b[1]]
                occ = []
                for f in s["forms"]:
                    for piece in [p.strip() for p in f.split("\n") if p.strip()]:
                        i = lt.find(piece)
                        while i >= 0:
                            occ.append((b[0] + i, b[0] + i + len(piece)))
                            i = lt.find(piece, i + 1)
                for c in cands:
                    if c.file != rel or not (b[0] <= c.start < b[1] + 1):
                        continue
                    for a, z in occ:
                        ov = min(z, c.end) - max(a, c.start)
                        key = (ov, -(c.end - c.start))      # most overlap, then the tightest candidate
                        if ov > 0 and (best is None or key > best[0]):
                            best = (key, c)
            if best is None:
                cause = "no_candidate"
            else:
                c = best[1]
                st = _stage(c, snap[c.id])
                cause = ("partial:" if c.verdict == "SECRET" else "kept:") + st
                cdet = c.value[:60]
                extra = _cinfo(c)
        ev.append(("leak", w, cause, {"repo": repo, "file": rel, "line": lo, "cat": s["category"],
                                      "mut": s["mutation"], "src": s.get("source", "creddata"), "cand": cdet,
                                      "form": s["forms"][0][:60], **extra}))
    # ---- decoys
    lines_cache = {}
    for d in labels["decoys"]:
        rel = d["file"]
        fi = by_rel.get(rel)
        if fi is None:
            continue
        if rel not in lines_cache:
            t = out_text.get(rel, fi.text)
            lines_cache[rel] = t.split("\n") if t.count("\n") == fi.text.count("\n") else None
        lines = lines_cache[rel]
        if lines is None or d["line"] > len(lines):
            ev.append(("decoy", 1, "linecount", {"repo": repo, "file": rel, "line": d["line"]}))
            continue
        line = lines[d["line"] - 1]
        ok = d["value"] in line if "value" in d else line == d["whole_line"]
        if ok:
            continue
        b = line_bounds(fi, d["line"])
        bl = []
        if b:
            lt = fi.text[b[0]:b[1]]
            if "value" in d:
                i = lt.find(d["value"])
                while i >= 0:
                    bl += blame(rel, b[0], b[1], b[0] + i, b[0] + i + len(d["value"]))
                    i = lt.find(d["value"], i + 1)
            if not bl:
                bl = blame(rel, b[0], b[1])
        cause = bl[0][0] if bl else "audit"
        c = bl[0][1] if bl else None
        ev.append(("decoy", 1, cause, {"repo": repo, "file": rel, "line": d["line"], "src": d.get("source"),
                                       "val": (d.get("value") or d.get("whole_line") or "")[:80],
                                       "cand": c.value[:60] if c else "", **(_cinfo(c) if c else {})}))
    # ---- collateral (scorer logic, per span instead of difflib segment)
    synth_files = {s["file"] for s in labels["secrets"] if s.get("source") == "synthetic"}
    labelled = defaultdict(set)
    for x in labels["secrets"] + labels["decoys"]:
        if x["file"] not in synth_files:
            for ln in range(x["line"], x.get("line_end", x["line"]) + 1):
                labelled[x["file"]].add(ln)
    forms = defaultdict(list)
    for s in labels["secrets"]:
        forms[s["file"]] += s["forms"]
    dvals = defaultdict(list)
    for d in labels["decoys"]:
        if "value" in d:
            dvals[d["file"]].append(d["value"])
    for fi in files:
        rel = fi.rel
        if fi.binary or rel not in out_text or out_text[rel] == fi.text:
            continue
        synth = rel in synth_files
        orig, san = fi.text.split("\n"), out_text[rel].split("\n")
        if len(orig) != len(san):
            continue
        n_file = 0
        for ln, (a, b2) in enumerate(zip(orig, san), 1):
            if a == b2 or (not synth and (ln in labelled[rel] or score.CRED_LIKE.search(a) or score.EMAIL.search(a))):
                continue
            known = score._occurrences(a, forms[rel]) + score._occurrences(a, dvals[rel])
            bnd = line_bounds(fi, ln)
            segs = []
            for s0, e0, lab, c in prov.get(rel, ()):
                if bnd and s0 < bnd[1] and bnd[0] < e0:
                    rs, re_ = s0 - bnd[0], e0 - bnd[0]
                    if not any(ks < re_ and rs < ke for ks, ke in known):
                        segs.append((lab, c))
            if not segs:
                # changed by audit or by an overlap the span map cannot see
                import difflib
                bad = sum(1 for op, i1, i2, _, _ in difflib.SequenceMatcher(None, a, b2, autojunk=len(a) > 5000).get_opcodes()
                          if op in ("replace", "delete") and not any(s < i2 and i1 < e for s, e in known))
                if bad:
                    segs = [("audit", None)] * (bad if synth else 1)
            if not synth:
                segs = segs[:1]
                if n_file >= score.CRED_FILE_CAP:
                    break
            for lab, c in segs:
                n_file += 1
                ev.append(("collat_synth" if synth else "collat_cred", 1, lab,
                           {"repo": repo, "file": rel, "line": ln, "cand": c.value[:60] if c else "", **(_cinfo(c) if c else {}),
                            "text": a.strip()[:100]}))
    nsec_w = sum(score.weight(s["mutation"]) for s in labels["secrets"])
    return repo, ev, nsec_w, len(labels["decoys"])


def main():
    global MODE
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="oracle", choices=["oracle", "offline"])
    ap.add_argument("--fold", default="ABC")
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--depth", type=int, default=3, help="cause prefix depth (':'-separated parts)")
    args = ap.parse_args()
    MODE = args.mode
    os.environ["ATTRIB_MODE"] = MODE
    repos = sorted(p.name[:-12] for p in BENCH.glob("*.labels.json"))
    repos = [r for r in repos if fold_of(r) in args.fold]
    allev = []
    W = D = 0
    with Pool(args.jobs, initializer=_init, initargs=(MODE,)) as pool:
        for repo, ev, w, nd in pool.imap_unordered(one, repos):
            allev += [(fold_of(repo),) + e for e in ev]
            W += w
            D += nd
    holdout = "D" in args.fold
    leaks = [e for e in allev if e[1] == "leak"]
    dmg = [e for e in allev if e[1] != "leak"]
    lw = sum(e[2] for e in leaks)
    print(f"mode={MODE} fold={args.fold} repos={len(repos)} secret_weight={W} leaked_weight={lw} "
          f"recall={1 - lw / W:.4f} labelled_decoys={D} damaged={len(dmg)} "
          f"(decoy={sum(1 for e in dmg if e[1] == 'decoy')}, collat_synth={sum(1 for e in dmg if e[1] == 'collat_synth')},"
          f" collat_cred={sum(1 for e in dmg if e[1] == 'collat_cred')})")
    prec = 1 - len(dmg) / (D + sum(1 for e in dmg if e[1] != "decoy"))
    rec = 1 - lw / W
    print(f"approx precision={prec:.4f} F1={2 * prec * rec / (prec + rec):.4f}")

    def cut(s):
        return ":".join(s.split(":")[:args.depth])
    print("\nLEAKS by cause (weight, count)")
    cw, cn = Counter(), Counter()
    for e in leaks:
        cw[cut(e[3])] += e[2]
        cn[cut(e[3])] += 1
    for k, w in cw.most_common(args.top):
        print(f"  {w:7.0f} {cn[k]:6}  {k}")
    print("\nDAMAGE by cause (decoy / collat_synth / collat_cred)")
    dc = defaultdict(Counter)
    for e in dmg:
        dc[cut(e[3])][e[1]] += 1
    for k, c in sorted(dc.items(), key=lambda x: -sum(x[1].values()))[:args.top]:
        print(f"  {sum(c.values()):6} {c['decoy']:6} {c['collat_synth']:6} {c['collat_cred']:6}  {k}")
    if args.json and not holdout:
        args.json.write_text(json.dumps([list(e) for e in allev], ensure_ascii=False, indent=0))


def _init(mode):
    global MODE
    MODE = mode


if __name__ == "__main__":
    main()
