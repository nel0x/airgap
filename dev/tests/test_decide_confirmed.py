"""decide.finalize marks fail-closed spans as unconfirmed (limits audit A6). Invented values."""
from __future__ import annotations

from airgap import cluster, decide
from airgap.model import RepoProfile
from test_rules_util import cand, classify, make_file

GREY = 'blob = "Xk29vLq7.Rt3m_Wz8pNc4b"\n'          # neutral identifier + random value -> tier H


def _grey():
    fi = make_file("g.py", GREY)
    c = cand(fi, "Xk29vLq7.Rt3m_Wz8pNc4b", gens=("G1", "G5"), ident="blob")
    classify([c], [fi])
    assert c.tier == "H"
    return fi, c


def test_fail_closed_span_is_unconfirmed(monkeypatch):
    monkeypatch.delenv("GATEWAY_UNASKED", raising=False)
    fi, c = _grey()
    (sp,) = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile())
    assert c.verdict_source == "fail_closed" and sp.confirmed is False


def test_mellum_verdict_span_is_confirmed():
    fi, c = _grey()
    cl = cluster.build([c], {fi.rel: fi})
    (sp,) = decide.finalize([c], cl, {cl[0].key: "SECRET"}, [], {fi.rel: fi}, RepoProfile())
    assert c.verdict_source == "mellum" and sp.confirmed is True


def test_rule_verdict_span_is_confirmed():
    fi = make_file("r.py", 'x = "Pz8Kq2Lm7Vb4Nw1R"\n')
    c = cand(fi, "Pz8Kq2Lm7Vb4Nw1R")
    c.id, c.tier, c.verdict, c.verdict_source = 0, "S", "SECRET", "rule"
    (sp,) = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile())
    assert sp.confirmed is True


def test_emergency_spans_and_degraded_status(monkeypatch):
    fi, c = _grey()

    def boom(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(decide, "_finalize", boom)
    status = {}
    (sp,) = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile(), status)
    assert status == {"degraded": True} and sp.confirmed is False
