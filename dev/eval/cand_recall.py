"""Weighted candidate recall (spec 7.3): share of labelled secret forms fully covered by at least one
candidate span of airgap.pipeline.gather(io.read_repo(repo)).

    .venv/bin/python dev/eval/cand_recall.py --fold ABC [--jobs 8] [--json results/cand_recall.json]

Weights as in organizers/score.py (plain = 1, mutated/synthetic = 2). Broken down by mutation, category,
file format and generator. A form that does not occur in its file is not counted (the scorer cannot leak
it either). A multi-line form is covered when each of its non-empty line pieces is covered.
Fold D (or "all"): aggregated numbers only, never single values or locations.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evalcommon as ec  # noqa: E402


class _Index:
    """Candidate spans of one file, sorted by start; lookups are restricted to the line of the piece."""

    def __init__(self, spans, line_starts):
        self.spans = sorted(spans)
        self.starts = [x[0] for x in self.spans]
        self.ls = line_starts

    def covering(self, s: int, e: int) -> list[tuple[int, int, tuple[str, ...]]]:
        import bisect
        lsx = self.ls[bisect.bisect_right(self.ls, s) - 1] if self.ls else 0
        i = bisect.bisect_left(self.starts, lsx)
        out = []
        while i < len(self.spans) and self.starts[i] <= s:
            if self.spans[i][1] >= e:
                out.append(self.spans[i])
            i += 1
        return out


def form_pieces(text: str, form: str, line_lo: int, line_hi: int, line_starts: list[int]) -> list[list[tuple[int, int]]] | None:
    """Locate a form in ``text``: list of occurrences, each a list of (start, end) pieces (one per
    non-empty line of the form, whitespace stripped). Prefers occurrences on the labelled lines,
    falls back to the whole file. None if the form does not occur at all."""
    import bisect

    def occ(lo: int, hi: int):
        res = []
        if "\n" not in form:
            f = form
            p = text.find(f, lo, hi)
            while p >= 0 and f:
                res.append([(p, p + len(f))])
                p = text.find(f, p + 1, hi)
            return res
        parts = [x for x in form.replace("\r", "").split("\n")]
        first = next((x for x in parts if x.strip()), None)
        if first is None:
            return res
        first = first.strip()
        p = text.find(first, lo, hi)
        while p >= 0:
            # line number where this first piece sits, then check the following pieces line by line
            ln = bisect.bisect_right(line_starts, p) if line_starts else 1
            idx0 = next(i for i, x in enumerate(parts) if x.strip())
            pieces, ok = [], True
            for k, part in enumerate(parts[idx0:]):
                if not part.strip():
                    continue
                L = ln + k
                if L > len(line_starts):
                    ok = False
                    break
                ls = line_starts[L - 1]
                le = line_starts[L] if L < len(line_starts) else len(text)
                seg = text[ls:le]
                q = seg.find(part.strip())
                if q < 0 or (k == 0 and ls + q != p):
                    ok = False
                    break
                pieces.append((ls + q, ls + q + len(part.strip())))
            if ok:
                res.append(pieces)
            p = text.find(first, p + 1, hi)
        return res

    if line_starts and 1 <= line_lo <= len(line_starts):
        lo = line_starts[line_lo - 1]
        hi = line_starts[line_hi] if line_hi < len(line_starts) else len(text)
        found = occ(lo, hi)
        if found:
            return found
    found = occ(0, len(text))
    return found[:1] if found else None


def analyse_repo(src: str, labels: dict, cands_by_file: dict[str, list[tuple[int, int, tuple[str, ...]]]],
                 texts: dict[str, tuple[str, list[int]]]) -> list[dict]:
    """One record per form: weight, mutation, category, fmt, covered, generators (of covering candidates),
    plus file/line for local analysis. Pure function, used by tests too."""
    recs = []
    index: dict[str, _Index] = {}
    for sec in labels["secrets"]:
        f = sec["file"]
        if f not in texts:
            continue
        text, ls = texts[f]
        if f not in index:
            index[f] = _Index(cands_by_file.get(f, []), ls)
        idx = index[f]
        lo = sec["line"]
        hi = sec.get("line_end", lo)
        for form in sec["forms"]:
            occs = form_pieces(text, form, lo, hi, ls)
            if occs is None:
                recs.append({"located": False, "mutation": sec["mutation"], "category": sec["category"].split(":")[0],
                             "fmt": ec.fmt_of(f), "w": ec.weight(sec["mutation"]), "file": f, "line": lo})
                continue
            cov, gens = False, set()
            for pieces in occs:
                hits = [idx.covering(s, e) for s, e in pieces]
                if all(hits):
                    cov = True
                    for h in hits:
                        for _, _, g in h:
                            gens.update(g)
                    break
            recs.append({"located": True, "covered": cov, "gens": sorted(gens), "mutation": sec["mutation"],
                         "category": sec["category"].split(":")[0], "fmt": ec.fmt_of(f),
                         "w": ec.weight(sec["mutation"]), "file": f, "line": lo})
    return recs


def _run_repo(args) -> tuple[str, list[dict], str]:
    bench, repo_id = args
    try:
        ag = ec.import_gateway()
        from airgap import io as agio, pipeline
    except Exception as exc:  # noqa: BLE001
        return repo_id, [], f"gateway import failed: {type(exc).__name__}: {exc}"
    try:
        files = agio.read_repo(Path(bench) / repo_id)
        cands = pipeline.gather(files)
    except Exception as exc:  # noqa: BLE001
        return repo_id, [], f"gather failed: {type(exc).__name__}"
    by_file: dict[str, list] = defaultdict(list)
    for c in cands:
        by_file[c.file].append((c.start, c.end, tuple(sorted(c.generators))))
    texts = {fi.rel: (fi.text, fi.line_starts) for fi in files if not fi.binary}
    labels = ec.load_labels(Path(bench), repo_id)
    return repo_id, analyse_repo(repo_id, labels, by_file, texts), ""


def summarize(recs: list[dict]) -> dict:
    """Aggregate form records into weighted/unweighted tables."""
    out = {"forms": 0, "unlocated": 0, "w_total": 0.0, "w_cov": 0.0, "n_cov": 0,
           "by": {k: defaultdict(lambda: [0.0, 0.0, 0, 0]) for k in ("mutation", "category", "fmt")},
           "gen": defaultdict(lambda: [0.0, 0.0])}
    for r in recs:
        if not r["located"]:
            out["unlocated"] += 1
            continue
        out["forms"] += 1
        out["w_total"] += r["w"]
        out["n_cov"] += r["covered"]
        out["w_cov"] += r["w"] * r["covered"]
        for k in ("mutation", "category", "fmt"):
            row = out["by"][k][r[k]]
            row[0] += r["w"] * r["covered"]
            row[1] += r["w"]
            row[2] += r["covered"]
            row[3] += 1
        for g in r.get("gens", []):
            out["gen"][g][0] += r["w"]
            out["gen"][g][1] += r["w"] if len(r["gens"]) == 1 else 0
    return out


def render(summary: dict, top: int = 25) -> str:
    L = []
    wt, wc = summary["w_total"], summary["w_cov"]
    L.append(f"weighted candidate recall: {ec.pct(wc, wt)}   forms: {summary['forms']}  "
             f"(unlocated, not counted: {summary['unlocated']})   unweighted: {ec.pct(summary['n_cov'], summary['forms'])}")
    for k, title in (("mutation", "by mutation"), ("category", "by category"), ("fmt", "by file format")):
        L.append(f"\n{title} (weighted covered/total, forms covered/total):")
        rows = sorted(summary["by"][k].items(), key=lambda kv: -(kv[1][1] - kv[1][0]))[:top]
        for name, (c, t, nc, nt) in rows:
            L.append(f"  {name:<22} {ec.pct(c, t):<26} forms {nc}/{nt}  missing_w={t - c:g}")
    L.append("\nby generator (weighted forms covered by it / of which only it):")
    for g, (a, b) in sorted(summary["gen"].items(), key=lambda kv: (len(kv[0]), kv[0])):
        L.append(f"  {g:<6} {a:g} / {b:g}")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bench", type=Path, default=ec.BENCH)
    ap.add_argument("--fold", default="ABC", help="A|B|C|D|ABC|all (default ABC)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--sample", type=int, default=0, help="only N repos of the fold (first N by id)")
    ap.add_argument("--json", type=Path, help="write aggregated tables (and, for folds A-C, miss locations) as json")
    ap.add_argument("--misses", type=int, default=0, help="folds A-C only: print N uncovered form locations (repo, file, line)")
    args = ap.parse_args(argv)

    try:
        ec.import_gateway()
        from airgap import io as _io, pipeline as _p  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        print(f"cannot import the gateway modules yet ({type(exc).__name__}: {exc}); nothing to measure", file=sys.stderr)
        return 2
    ids = ec.repos_in_fold(args.bench, args.fold)
    if args.sample:
        ids = ids[:args.sample]
    jobs = [(str(args.bench), r) for r in ids]
    recs, errors = [], defaultdict(int)
    holdout = ec.is_holdout(args.fold)
    if args.jobs > 1:
        with ProcessPoolExecutor(args.jobs) as pool:
            results = list(pool.map(_run_repo, jobs))
    else:
        results = [_run_repo(j) for j in jobs]
    for rid, rr, err in results:
        for r in rr:
            r["repo"] = rid
        recs += rr
        if err:
            errors[err] += 1
    if errors:
        print("errors: " + "; ".join(f"{k} x{v}" for k, v in errors.items()), file=sys.stderr)
    summ = summarize(recs)
    print(f"fold {args.fold}: {len(ids)} repos" + ("  [holdout: aggregated numbers only]" if holdout else ""))
    print(render(summ))
    if not holdout and args.misses:
        miss = [r for r in recs if r["located"] and not r["covered"]][:args.misses]
        print("\nuncovered forms (repo file:line mutation category):")
        for r in miss:
            print(f"  {r['repo']} {r['file']}:{r['line']} {r['mutation']} {r['category']}")
    if args.json:
        data = {"fold": args.fold, "repos": len(ids), "weighted_recall": summ["w_cov"] / summ["w_total"] if summ["w_total"] else 1.0,
                "unlocated": summ["unlocated"],
                "by": {k: {n: {"covered_w": v[0], "total_w": v[1], "covered": v[2], "total": v[3]} for n, v in d.items()}
                       for k, d in summ["by"].items()},
                "generators": {g: {"w": a, "only_w": b} for g, (a, b) in summ["gen"].items()}}
        if not holdout:
            data["misses"] = [{k: r[k] for k in ("repo", "file", "line", "mutation", "category", "fmt")}
                              for r in recs if r["located"] and not r["covered"]]
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(data, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
