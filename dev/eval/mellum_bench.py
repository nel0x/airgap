"""Mellum2 verdicts on the tier-H clusters of labelled repos, per prompt variant, against the labels.

    set -a; source .env; set +a
    .venv/bin/python dev/eval/mellum_bench.py --fold ABC --variants base,ctx2 --parallel 12 --json results/mbench.json

Stage 1 (process pool, no key): pipeline up to the clusters, the truth of every cluster from the labels and the
prompts of every variant. Stage 2 (threads): the prompts go to MELLUM_URL (model MELLUM_MODEL), answers are cached
on disk per (variant parameters, prompt). Stage 3: accuracy, weighted loss and tokens per variant and per class.

A cluster's truth is the label oracle's verdict. Its stake is what a wrong verdict costs in the score:
  w_sec   weight of the labelled secrets its members cover (2 mutated/synthetic, 1 plain) - lost by a wrong SAFE
  n_dmg   members on decoys or on unlabelled lines whose change counts as damage         - lost by a wrong SECRET
Fold D is printed in aggregate only; per-cluster details are written to --json for folds A-C.
Development only: never part of the image. The gateway tree comes from AIRGAP_TREE (a frozen copy) or the repo.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TREE = Path(os.environ.get("AIRGAP_TREE", ROOT))
BENCH = ROOT / "bench" / "dev"
sys.path.insert(0, str(TREE / "gateway"))
sys.path.insert(0, str(TREE / "dev" / "oracle"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
CRED_LIKE = re.compile(r"(?i)(?:pass|pwd|secret|token|api[_-]?key|auth|credential|private[_-]?key|access[_-]?key|salt)"
                       r"\w*[\"']?\s*(?::=|=>|[:=])|://[^\s:/@]+:[^\s@/]+@|^[\s\"']*[A-Za-z0-9+/=]{40,}[\"',]*$")


def fold_of(repo: str) -> str:
    return "ABCD"[int(hashlib.sha1(repo.encode()).hexdigest(), 16) % 4]


# ------------------------------------------------------------------------------------------------ stage 1

def prep(job):
    repo, variant_names, group = job
    os.environ["GATEWAY_LOG"] = "off"
    os.environ.pop("MELLUM_KEY", None)                 # the pipeline must not reach the network from here
    from airgap import cluster as cluster_mod, io, mellum, pipeline, profile as profile_mod, rules
    from oracle_gateway import make_judge
    import mellum_variants as V
    labels = json.load(open(BENCH / f"{repo}.labels.json"))
    synth = {s["file"] for s in labels["secrets"] if s.get("source") == "synthetic"}
    sec, dec = defaultdict(list), defaultdict(list)
    for i, s in enumerate(labels["secrets"]):
        for ln in range(s["line"], s.get("line_end", s["line"]) + 1):
            sec[s["file"], ln].append((i, s))
    for d in labels["decoys"]:
        dec[d["file"], d["line"]].append(d.get("value") or d.get("whole_line") or "")
    files = io.read_repo(BENCH / repo)
    by_rel = {f.rel: f for f in files}
    cands = pipeline.gather(files)
    prof = profile_mod.build(files)
    rules.classify(cands, by_rel, prof)
    by_id = {c.id: c for c in cands}
    clusters = cluster_mod.build([c for c in cands if c.tier == "H"], by_rel)
    truth = make_judge(labels)(clusters, cands, by_rel, prof)
    meta = {}
    items = []
    for cl in clusters:
        ids = list(cl.representatives) or list(cl.members[:3])
        reps = [by_id[i] for i in ids[:3] if i in by_id]
        if not reps:
            continue
        hit_secrets, dmg_lines, free = {}, set(), 0
        for cid in cl.members:
            c = by_id.get(cid)
            if c is None:
                continue
            hit = [(i, s) for i, s in sec.get((c.file, c.line), []) if any(f in c.value or c.value in f for f in s["forms"])]
            if hit:
                for i, s in hit:
                    hit_secrets[i] = 1.0 if s["mutation"] == "none" else 2.0
            elif any(c.value in d or d in c.value for d in dec.get((c.file, c.line), [])):
                dmg_lines.add(("decoy", c.file, c.line, c.value))
            elif c.file in synth:
                dmg_lines.add(("syn", c.file, c.line, c.value))
            elif (c.file, c.line) in sec or (c.file, c.line) in dec or CRED_LIKE.search(c.line_text or "") \
                    or EMAIL.search(c.line_text or ""):
                free += 1
            else:
                dmg_lines.add(("crd", c.file, c.line))          # CredData: at most one unit per unlabelled line
        c0 = reps[0]
        cal = [r[4:] for r, _ in c0.evidence if r.startswith("cal:")]
        sig = (c0.features or {}).get("ekind", c0.kind) + "|" + (cal[0] if cal else (c0.features or {}).get("rule")
                                                                  or "+".join(sorted(r for r, _ in c0.evidence)))
        if group:
            try:
                from airgap import features as F_
                sig = str(eval(group, {"c": c0, "f": c0.features or {}, "names": {r for r, _ in c0.evidence},
                                       "cal": cal[0] if cal else "", "re": re, "F": F_, "n": len(cl.members)}))
            except Exception as exc:  # noqa: BLE001
                sig = "error:" + type(exc).__name__
        meta[cl.key] = {"repo": repo, "fold": fold_of(repo), "truth": truth.get(cl.key, "SAFE"),
                        "w_sec": sum(hit_secrets.values()), "n_dmg": len(dmg_lines),
                        "n_decoy": sum(1 for d in dmg_lines if d[0] == "decoy"), "free": free,
                        "members": len(cl.members), "sig": sig, "kind": c0.kind,
                        "file": c0.file, "line": c0.line, "value": c0.value[:80],
                        "ctx": (c0.line_text or "").strip()[:200]}
        items.append(mellum._Item(cl, reps))
    batches = []
    for name in variant_names:
        var = V.VARIANTS[name]
        for chunk in mellum._chunks(items, var.get("batch", mellum.BATCH_MAX)):
            text = var["build"](mellum, chunk, by_rel, prof)
            batches.append({"repo": repo, "variant": name, "prompt": text, "keys": [it.cluster.key for it in chunk]})
    return repo, meta, batches


# ------------------------------------------------------------------------------------------------ stage 2

class Caller:
    def __init__(self, cache_dir: Path, offline: bool = False):
        self.offline = offline                # answers from the cache only: needs no key and no network
        self.url = os.environ.get("MELLUM_URL", "").rstrip("/")
        if self.url and not self.url.endswith("/chat/completions"):
            self.url = self.url.split("/v1")[0].rstrip("/") + "/v1/chat/completions"
        self.model = os.environ.get("MELLUM_MODEL") or "JetBrains/Mellum2.1-12B-A2.5B-Thinking"
        self._key = os.environ.get("MELLUM_KEY", "")
        if not offline and not (self.url and self._key):
            sys.exit("MELLUM_URL and MELLUM_KEY are needed (or --offline for cached answers only)")
        self.cache = cache_dir
        self.cache.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.stats = Counter()

    def call(self, prompt: str, max_tokens: int, think: bool, salt: str = "") -> dict:
        h = hashlib.sha256(json.dumps([self.model, prompt, max_tokens, think, salt]).encode()).hexdigest()
        path = self.cache / f"{h}.json"
        if path.is_file():
            try:
                return json.loads(path.read_text())
            except Exception:  # noqa: BLE001
                pass
        if self.offline:
            return {"text": None, "prompt_tokens": 0, "completion_tokens": 0, "finish": "", "s": 0.0, "status": 0}
        body = {"model": self.model, "messages": [{"role": "user", "content": prompt}], "temperature": 0,
                "max_tokens": int(max_tokens)}
        if not think:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        out = {"text": None, "prompt_tokens": 0, "completion_tokens": 0, "finish": "", "s": 0.0, "status": 0}
        for attempt in range(4):
            t = time.monotonic()
            try:
                req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST", headers={
                    "Content-Type": "application/json", "Authorization": "Bearer " + self._key})
                with urllib.request.urlopen(req, timeout=600) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                msg = data["choices"][0]["message"]
                u = data.get("usage") or {}
                out = {"text": msg.get("content") or "", "prompt_tokens": int(u.get("prompt_tokens") or 0),
                       "completion_tokens": int(u.get("completion_tokens") or 0),
                       "finish": str(data["choices"][0].get("finish_reason") or ""), "s": time.monotonic() - t,
                       "status": 200}
                break
            except urllib.error.HTTPError as e:
                out["status"] = e.code
                with self.lock:
                    self.stats[f"http_{e.code}"] += 1
                time.sleep(2 + 4 * attempt)
            except Exception as exc:  # noqa: BLE001
                with self.lock:
                    self.stats["net_" + type(exc).__name__] += 1
                time.sleep(2 + 4 * attempt)
        if out["status"] == 200:
            path.write_text(json.dumps(out))
            with self.lock:
                self.stats["requests"] += 1
        return out


# ------------------------------------------------------------------------------------------------ stage 3

def summarise(name: str, rows: list[dict], show_classes: int, folds: str) -> dict:
    n = len(rows)
    ans = [r for r in rows if r["got"] in ("SECRET", "SAFE")]
    ok = sum(1 for r in ans if r["got"] == r["truth"])
    sec = [r for r in rows if r["truth"] == "SECRET"]
    safe = [r for r in rows if r["truth"] == "SAFE"]
    # no verdict = masked (fail closed): counts as SECRET in the loss
    def said_secret(r):
        return r["got"] != "SAFE"
    w_tot = sum(r["w_sec"] for r in sec)
    w_lost = sum(r["w_sec"] for r in sec if not said_secret(r))
    d_tot = sum(r["n_dmg"] for r in safe)
    d_lost = sum(r["n_dmg"] for r in safe if said_secret(r))
    out = {"variant": name, "clusters": n, "answered": len(ans), "acc": ok / max(1, len(ans)),
           "sec_ok": sum(1 for r in sec if said_secret(r)), "sec": len(sec),
           "safe_ok": sum(1 for r in safe if not said_secret(r)), "safe": len(safe),
           "w_lost": w_lost, "w_tot": w_tot, "d_lost": d_lost, "d_tot": d_tot,
           "tokens_in": sum(r["tok_in"] for r in rows), "tokens_out": sum(r["tok_out"] for r in rows)}
    print(f"\n== {name} [{folds}]: clusters={n} answered={len(ans)} accuracy={out['acc']:.3f} | "
          f"secrets kept masked {out['sec_ok']}/{len(sec)} (weight lost {w_lost:.0f}/{w_tot:.0f}) | "
          f"safe left alone {out['safe_ok']}/{len(safe)} (damage {d_lost}/{d_tot}) | "
          f"tokens in/out per cluster {out['tokens_in'] / max(1, n):.0f}/{out['tokens_out'] / max(1, n):.0f}")
    if show_classes:
        by = defaultdict(list)
        for r in rows:
            by[r["sig"]].append(r)
        print(f"   {'n':>4} {'secOK':>6} {'secMISS':>7} {'wLost':>5} {'safeOK':>6} {'safeMISS':>8} {'dmg':>4}  class")
        for sig, lst in sorted(by.items(), key=lambda x: -len(x[1]))[:show_classes]:
            s_ok = sum(1 for r in lst if r["truth"] == "SECRET" and said_secret(r))
            s_mi = sum(1 for r in lst if r["truth"] == "SECRET" and not said_secret(r))
            wl = sum(r["w_sec"] for r in lst if r["truth"] == "SECRET" and not said_secret(r))
            f_ok = sum(1 for r in lst if r["truth"] == "SAFE" and not said_secret(r))
            f_mi = sum(1 for r in lst if r["truth"] == "SAFE" and said_secret(r))
            dl = sum(r["n_dmg"] for r in lst if r["truth"] == "SAFE" and said_secret(r))
            print(f"   {len(lst):4} {s_ok:6} {s_mi:7} {wl:5.0f} {f_ok:6} {f_mi:8} {dl:4}  {sig[:90]}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fold", default="ABC")
    ap.add_argument("--repos", default="", help="comma separated repo ids (overrides --fold)")
    ap.add_argument("--sample", type=int, default=0, help="random sample of this many repos")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--variants", default="base")
    ap.add_argument("--parallel", type=int, default=12)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--classes", type=int, default=0)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--cache", type=Path, default=ROOT / "results" / "mbench_cache")
    ap.add_argument("--dry", action="store_true", help="stage 1 only: counts and estimated prompt size")
    ap.add_argument("--offline", action="store_true", help="cached answers only; uncached requests are left out")
    ap.add_argument("--group", default="", help="python expression over c, f, names, cal: the class of a cluster")
    args = ap.parse_args()
    import mellum_variants as V
    from airgap import mellum
    names = [v for v in args.variants.split(",") if v]
    for v in names:
        if v not in V.VARIANTS:
            sys.exit(f"unknown variant {v}; known: {', '.join(sorted(V.VARIANTS))}")
    repos = sorted(p.name[:-12] for p in BENCH.glob("*.labels.json"))
    if args.repos:
        repos = [r for r in args.repos.split(",") if r]
    else:
        repos = [r for r in repos if fold_of(r) in args.fold]
        if args.sample:
            random.Random(args.seed).shuffle(repos)
            repos = sorted(repos[:args.sample])
    meta, batches = {}, []
    with Pool(args.jobs) as pool:
        for repo, m, b in pool.imap_unordered(prep, [(r, names, args.group) for r in repos]):
            for k, v in m.items():
                meta[repo, k] = v
            batches += b
    print(f"repos={len(repos)} clusters={len(meta)} requests={len(batches)} "
          f"prompt_chars={sum(len(b['prompt']) for b in batches)}")
    if args.dry:
        return
    caller = Caller(args.cache, args.offline)
    t0 = time.monotonic()

    def run(b):
        var = V.VARIANTS[b["variant"]]
        think = var.get("think", True)
        mt = var.get("max_tokens", lambda n, th: mellum._max_tokens(n, th))(len(b["keys"]), think)
        res = caller.call(b["prompt"], mt, think, var.get("salt", ""))
        text = mellum._strip_thinking(res["text"]) if res["text"] is not None else None
        verdicts = var.get("parse", lambda t, n: mellum.parse_answer(t, n)[0])(text, len(b["keys"])) if text else {}
        return b, res, verdicts

    rows_by_variant = defaultdict(list)
    done = 0
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        for b, res, verdicts in pool.map(run, batches):
            done += 1
            if done % 50 == 0:
                print(f"  {done}/{len(batches)} requests, {time.monotonic() - t0:.0f}s", flush=True)
            n = len(b["keys"])
            if res["status"] == 0 and args.offline:
                continue
            for i, key in enumerate(b["keys"], 1):
                m = meta[b["repo"], key]
                rows_by_variant[b["variant"]].append(dict(
                    m, key=key, got=verdicts.get(i, "NONE" if res["status"] == 200 else "ERROR"),
                    tok_in=res["prompt_tokens"] / n, tok_out=res["completion_tokens"] / n, finish=res["finish"]))
    print(f"stage 2: {time.monotonic() - t0:.0f}s, new requests={caller.stats.get('requests', 0)}, "
          f"errors={ {k: v for k, v in caller.stats.items() if k != 'requests'} }")
    summary = []
    for name in names:
        rows = rows_by_variant[name]
        for folds in (("ABC", "D") if set(args.fold) > set("ABC") or args.repos else (args.fold,)):
            sel = [r for r in rows if r["fold"] in folds]
            if sel:
                summary.append(dict(summarise(name, sel, args.classes if folds != "D" else 0, folds), folds=folds))
        if not args.repos and len(args.fold) > 1:
            summary.append(dict(summarise(name, rows, 0, "all"), folds="all"))
    if args.json:
        keep = {name: [r if r["fold"] != "D" else {k: r[k] for k in ("repo", "fold", "key", "truth", "got", "w_sec",
                                                                    "n_dmg", "sig", "tok_in", "tok_out")}
                       for r in rows] for name, rows in rows_by_variant.items()}
        args.json.write_text(json.dumps({"summary": summary, "rows": keep}))


if __name__ == "__main__":
    main()
