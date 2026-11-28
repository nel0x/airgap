"""Tests for the dev harness (dev/eval, dev/oracle) with tiny invented repos and labels in the bench format."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dev" / "eval"))
sys.path.insert(0, str(ROOT / "dev" / "oracle"))

import cand_recall  # noqa: E402
import evalcommon as ec  # noqa: E402
import failures  # noqa: E402
import folds  # noqa: E402
import oracle_gateway  # noqa: E402
import report_diff  # noqa: E402
from airgap.model import Candidate, Cluster, FileInfo  # noqa: E402


def make_fi(rel, text):
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return FileInfo(rel=rel, raw=text.encode(), text=text, line_starts=starts)


def make_bench(tmp_path, ids=("r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8")):
    bench = tmp_path / "bench"
    for rid in ids:
        (bench / rid / "src").mkdir(parents=True)
        (bench / rid / "src" / "a.py").write_text('x = "zq81-invented"\ny = 1\n')
        lab = {"repo": rid,
               "secrets": [{"id": 1, "file": "src/a.py", "line": 1, "start": 5, "end": 18, "category": "Password",
                            "mutation": "none", "forms": ["zq81-invented"], "multiline": False, "source": "creddata"}],
               "decoys": [{"file": "src/a.py", "line": 2, "value": "1", "source": "creddata"}]}
        (bench / f"{rid}.labels.json").write_text(json.dumps(lab))
    return bench


# ---------------- folds
def test_fold_is_stable_and_total():
    assert ec.fold_of("abc") == ec.fold_of("abc")
    letters = {ec.fold_of(f"repo{i}") for i in range(200)}
    assert letters == set("ABCD")


def test_build_folds_partition(tmp_path):
    bench = make_bench(tmp_path, ids=tuple(f"r{i}" for i in range(40)))
    out = tmp_path / "folds"
    res = folds.build(bench, out)
    assert sorted(res["A"] + res["B"] + res["C"] + res["D"]) == sorted(f"r{i}" for i in range(40))
    assert sorted(res["ABC"]) == sorted(res["A"] + res["B"] + res["C"])
    for name in folds.DIRS:
        for rid in res[name]:
            assert (out / name / rid / "src" / "a.py").is_file()
            assert (out / name / f"{rid}.labels.json").is_file()
        assert len(list((out / name).glob("*.labels.json"))) == len(res[name])
    folds.build(bench, out)  # idempotent


def test_fold_members():
    assert ec.fold_members("ABC") == set("ABC")
    assert ec.fold_members("all") == set("ABCD")
    assert ec.is_holdout("D") and ec.is_holdout("all") and not ec.is_holdout("ABC")
    with pytest.raises(ValueError):
        ec.fold_members("X")


# ---------------- candidate recall
def test_analyse_repo_single_and_multiline():
    text = 'pw = "s3cr3t-value"\n-----BEGIN KEY-----\n  AAAABBBB\n  CCCCDDDD\n-----END KEY-----\nrest\n'
    fi = make_fi("k.txt", text)
    labels = {"secrets": [
        {"file": "k.txt", "line": 1, "category": "Password", "mutation": "none", "forms": ["s3cr3t-value"]},
        {"file": "k.txt", "line": 2, "line_end": 5, "category": "PEM Private Key", "mutation": "rename",
         "forms": ["-----BEGIN KEY-----\nAAAABBBB\nCCCCDDDD\n-----END KEY-----", "notinfile-zzz"]}]}
    p = text.index("s3cr3t")
    a = text.index("AAAABBBB")
    c = text.index("CCCCDDDD")
    b = text.index("-----BEGIN")
    e = text.index("-----END")
    cands = {"k.txt": [(p, p + 12, ("G1",)), (b, b + 19, ("G6",)), (a, a + 8, ("G6",)), (c, c + 8, ("G6",)),
                       (e, e + 17, ("G6",))]}
    recs = cand_recall.analyse_repo("r", labels, cands, {"k.txt": (fi.text, fi.line_starts)})
    assert [r["located"] for r in recs] == [True, True, False]
    assert recs[0]["covered"] and recs[0]["gens"] == ["G1"]
    assert recs[1]["covered"] and recs[1]["gens"] == ["G6"] and recs[1]["w"] == 2.0
    s = cand_recall.summarize(recs)
    assert s["unlocated"] == 1 and s["forms"] == 2 and s["w_total"] == 3.0 and s["w_cov"] == 3.0


def test_analyse_repo_partial_cover_is_a_miss():
    text = 'token = "abcdefghijkl"\n'
    fi = make_fi("a.py", text)
    p = text.index("abcdef")
    labels = {"secrets": [{"file": "a.py", "line": 1, "category": "Token", "mutation": "b64", "forms": ["abcdefghijkl"]}]}
    # candidate stops short, another one covers the rest: only a single candidate counts
    cands = {"a.py": [(p, p + 6, ("G1",)), (p + 6, p + 12, ("G2",))]}
    recs = cand_recall.analyse_repo("r", labels, cands, {"a.py": (fi.text, fi.line_starts)})
    assert recs[0]["covered"] is False
    cands = {"a.py": [(p - 1, p + 13, ("G1", "G2"))]}
    recs = cand_recall.analyse_repo("r", labels, cands, {"a.py": (fi.text, fi.line_starts)})
    assert recs[0]["covered"] and recs[0]["gens"] == ["G1", "G2"]
    out = cand_recall.render(cand_recall.summarize(recs))
    assert "weighted candidate recall" in out and "G1" in out


def test_cand_recall_main_degrades_without_gateway(tmp_path, monkeypatch, capsys):
    def boom():
        raise ImportError("not there")
    monkeypatch.setattr(ec, "import_gateway", boom)
    assert cand_recall.main(["--bench", str(make_bench(tmp_path)), "--fold", "ABC"]) == 2


# ---------------- failures and report_diff
def make_report(bench, leak_ids=(), damage_ids=(), time_=1.0, collateral=0):
    repos = []
    for lab in sorted(bench.glob("*.labels.json")):
        rid = lab.name.removesuffix(".labels.json")
        leaked = rid in leak_ids
        intact = [rid not in damage_ids]
        sources = ["creddata"]
        if collateral:
            intact += [False] * collateral
            sources += ["collateral"] * collateral
        repos.append({"repo": rid, "time": time_, "ok": True, "error": "",
                      "secrets": [{"mutation": "none", "category": "Password", "leaked": leaked, "source": "creddata"}],
                      "decoy_sources": sources, "decoys_intact": intact,
                      "consistency": 1.0, "roundtrip": 1.0, "parse": 1.0})
    return {"summary": {}, "repos": repos}


def test_failures_groups_and_hides_holdout(tmp_path):
    bench = make_bench(tmp_path, ids=tuple(f"r{i}" for i in range(30)))
    rep = make_report(bench, leak_ids={f"r{i}" for i in range(30)}, damage_ids={"r1"}, collateral=2)
    data = failures.collect(rep, bench, "ABC")
    n_abc = len(ec.repos_in_fold(bench, "ABC"))
    assert len(data["leaks"]) == n_abc
    assert sum(data["collateral"].values()) == 2 * n_abc
    txt = failures.render(data, "ABC", top=5, locations=2)
    assert "LEAKED by mutation" in txt and "src/a.py:1" in txt and "zq81" not in txt
    d = failures.collect(rep, bench, "D")
    txt_d = failures.render(d, "D", top=5, locations=2)
    assert "holdout" in txt_d and "src/a.py" not in txt_d and "LOCATIONS" not in txt_d


def test_report_diff(tmp_path):
    bench = make_bench(tmp_path, ids=tuple(f"r{i}" for i in range(12)))
    old = make_report(bench, leak_ids={"r1"}, time_=2.0)
    new = make_report(bench, leak_ids={"r1", "r2"}, damage_ids={"r3"}, time_=5.0)
    p_old, p_new = tmp_path / "o.json", tmp_path / "n.json"
    p_old.write_text(json.dumps(old))
    p_new.write_text(json.dumps(new))
    txt = report_diff.compare(report_diff.load(p_old, "all"), report_diff.load(p_new, "all"))
    assert "per-repo regressions: 2" in txt
    assert "r2: leaked weight" in txt and "r3: damaged decoys" in txt
    assert "slowest new" in txt and "recall by mutation" in txt
    assert report_diff.main([str(p_old), str(p_new), "--fold", "ABC"]) == 0


# ---------------- oracle
def _cand(i, fi, needle, occurrence=0):
    p = -1
    for _ in range(occurrence + 1):
        p = fi.text.index(needle, p + 1)
    return Candidate(file=fi.rel, start=p, end=p + len(needle), value=needle, id=i)


def test_oracle_judge():
    fi = make_fi("c.py", 'password = "invented-pw-1"\nname = "hello"\nkey = "invented-pw-1"\n')
    labels = {"secrets": [{"file": "c.py", "line": 1, "category": "Password", "mutation": "none",
                           "forms": ["invented-pw-1"]}], "decoys": []}
    judge = oracle_gateway.make_judge(labels)
    cands = [_cand(0, fi, "invented-pw-1"), _cand(1, fi, "hello"), _cand(2, fi, "invented-pw-1", 1),
             _cand(3, fi, "password")]
    clusters = [Cluster(key="a", members=[0], representatives=[0]), Cluster(key="b", members=[1], representatives=[1]),
                Cluster(key="c", members=[2], representatives=[2]), Cluster(key="d", members=[3], representatives=[3]),
                Cluster(key="e", members=[1, 0], representatives=[1, 0]), Cluster(key="f", members=[], representatives=[])]
    v = judge(clusters, cands, {"c.py": fi}, None)
    # line 3 holds the same text but is not labelled there: SAFE (the judge goes by labelled lines)
    assert v == {"a": "SECRET", "b": "SAFE", "c": "SAFE", "d": "SAFE", "e": "SECRET", "f": "SAFE"}


def test_oracle_multiline_forms():
    fi = make_fi("p.txt", "-----BEGIN X-----\n  QUJDREVGR0g=\n-----END X-----\n")
    labels = {"secrets": [{"file": "p.txt", "line": 1, "line_end": 3, "category": "PEM", "mutation": "none",
                           "forms": ["-----BEGIN X-----\nQUJDREVGR0g=\n-----END X-----"]}]}
    judge = oracle_gateway.make_judge(labels)
    c = _cand(0, fi, "QUJDREVGR0g=")
    assert judge([Cluster(key="k", members=[0], representatives=[0])], [c], {"p.txt": fi}, None) == {"k": "SECRET"}


def test_oracle_main_requires_labels(tmp_path, monkeypatch):
    monkeypatch.delenv("ORACLE_LABELS", raising=False)
    src = tmp_path / "rid"
    src.mkdir()
    rc = oracle_gateway.main(["sanitize", "--in", str(src), "--out", str(tmp_path / "o"), "--map", str(tmp_path / "m.json")])
    assert rc == 2
