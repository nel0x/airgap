"""decide.finalize (spec 8.8 fail-closed, 8.9 propagation / conflicts) and cluster.build (spec 8.7)."""
from __future__ import annotations

import pytest

from airgap import cluster, decide
from airgap.model import Candidate, Cluster, RepoProfile
from test_rules_util import cand, classify, make_file, masked_values

GREY = 'blob = "Xk29vLq7.Rt3m_Wz8pNc4b"\n'          # neutral identifier + random value -> tier H


def _grey():
    fi = make_file("g.py", GREY)
    return fi, cand(fi, "Xk29vLq7.Rt3m_Wz8pNc4b", gens=("G1", "G5"), ident="blob")


def test_grey_candidate_is_tier_h():
    fi, c = _grey()
    classify([c], [fi])
    assert c.tier == "H"


def test_fail_closed_without_verdict(monkeypatch):
    monkeypatch.delenv("GATEWAY_UNASKED", raising=False)
    fi, c = _grey()
    assert masked_values([c], [fi]) == {"Xk29vLq7.Rt3m_Wz8pNc4b"}
    assert c.verdict_source == "fail_closed"


def test_unasked_keep(monkeypatch):
    monkeypatch.setenv("GATEWAY_UNASKED", "keep")
    fi, c = _grey()
    assert masked_values([c], [fi]) == set()


def test_cluster_missing_from_clusters_list_still_fails_closed(monkeypatch):
    monkeypatch.delenv("GATEWAY_UNASKED", raising=False)
    fi, c = _grey()
    classify([c], [fi])
    spans = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile())
    assert [s.value for s in spans] == [c.value]


def test_cluster_verdict_applies_to_all_members():
    fi = make_file("t.py", "".join(f'blob{i} = "Xk29vLq7.Rt3m_Wz8pNc{i:02d}"\n' for i in range(6)))
    cs = [cand(fi, f"Xk29vLq7.Rt3m_Wz8pNc{i:02d}", gens=("G1", "G5"), ident=f"blob{i}") for i in range(6)]
    classify(cs, [fi])
    clusters = cluster.build([c for c in cs if c.tier == "H"], {fi.rel: fi})
    assert len(clusters) == 1 and len(clusters[0].representatives) == 3
    spans = decide.finalize(cs, clusters, {clusters[0].key: "SAFE"}, [], {fi.rel: fi}, RepoProfile())
    assert spans == []
    assert {c.verdict_source for c in cs} == {"mellum", "cluster"}


def test_secret_verdict_lowercase_and_garbage_verdicts():
    fi, c = _grey()
    classify([c], [fi])
    cl = cluster.build([c], {fi.rel: fi})
    assert [s.value for s in decide.finalize([c], cl, {cl[0].key: "secret"}, [], {fi.rel: fi}, RepoProfile())] \
        == [c.value]
    c2 = _grey()[1]
    classify([c2], [fi])
    cl2 = cluster.build([c2], {fi.rel: fi})
    # an unclear answer is no verdict -> fail closed
    assert decide.finalize([c2], cl2, {cl2[0].key: "MAYBE"}, [], {fi.rel: fi}, RepoProfile())


def test_split_group_propagation():
    fi = make_file("s.py", '_DB_PW_A = "Kirschbl"\n_DB_PW_B = "ute77!x"\nDB_PASSWORD = _DB_PW_A + _DB_PW_B\n')
    a = cand(fi, "Kirschbl", kind="credential", gens=("G1", "G8"), ident="_DB_PW_A", group="split:s.py:12",
             decoded="Kirschblute77!x")
    b = cand(fi, "ute77!x", kind="credential", gens=("G1", "G8"), ident="_DB_PW_B", group="split:s.py:12",
             decoded="Kirschblute77!x")
    masked = masked_values([a, b], [fi], verdicts={"ute77!x": "SECRET", "Kirschbl": "SAFE"})
    assert masked == {"Kirschbl", "ute77!x"}


def test_lexer_groups_do_not_propagate():
    text = 'MSG = """Please enter the password\nQk8vZ2mR7xLp4Wn9 is wrong"""\n'
    fi = make_file("m.py", text)
    a = cand(fi, "Please enter the password", group="lit:1")
    b = cand(fi, "Qk8vZ2mR7xLp4Wn9 is wrong", group="lit:1")
    masked = masked_values([a, b], [fi])
    assert "Please enter the password" not in masked


PEM = ("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBkg4LVWM9nuwNSkRPvU2fMOI5Ac4w/DynyFrLuWpCwXoAoGCCqGSM49\n"
       "AwEHoUQDQgAEc1m9rN0TrlQbwz5XnK7JdD4cOQwF8nVsHkx1Hk3ZpXv7Zz3+2Jv8\n-----END EC PRIVATE KEY-----\n")


def test_pem_group_masks_whole_body():
    fi = make_file("k.pem", PEM, fmt="text")
    lines = PEM.splitlines()[1:3]
    cs = [cand(fi, ln, kind="private_key", gens=("G12",), role="prose", group="pem:1") for ln in lines]
    assert masked_values(cs, [fi]) == set(lines)


def test_certificate_body_is_safe():
    cert = PEM.replace("EC PRIVATE KEY", "CERTIFICATE")
    fi = make_file("c.pem", cert, fmt="text")
    cs = [cand(fi, ln, kind="private_key", gens=("G12",), role="prose", group="pem:2")
          for ln in cert.splitlines()[1:3]]
    assert masked_values(cs, [fi]) == set()


def test_value_propagation_to_docs_but_not_into_code():
    secret = "Tq7mZ2xKp9Lw4Rv8"
    conf = make_file("conf.py", f'password = "{secret}"\n')
    readme = make_file("README.md", f"Use {secret} for the staging box.\n", fmt="markdown")
    code = make_file("lib.py", f"x = obj.{secret}\n")          # identifier position, no candidate here
    c = cand(conf, secret, kind="credential", gens=("G1", "G3"), ident="password")
    by = {f.rel: f for f in (conf, readme, code)}
    classify([c], list(by.values()))
    assert c.tier == "S"
    spans = decide.finalize([c], [], {}, [], by, RepoProfile())
    files = {(s.file, s.value) for s in spans}
    assert ("conf.py", secret) in files and ("README.md", secret) in files
    assert not any(s.file == "lib.py" for s in spans)


def test_fail_closed_values_are_not_propagated():
    fi, c = _grey()
    other = make_file("notes.md", "see Xk29vLq7.Rt3m_Wz8pNc4b\n", fmt="markdown")
    classify([c], [fi, other])
    spans = decide.finalize([c], [], {}, [], {fi.rel: fi, other.rel: other}, RepoProfile())
    assert {s.file for s in spans} == {"g.py"}


def test_unspecific_secret_stays_local():
    a = make_file("a.py", 'password = "admin"\nuser = "admin"\n')
    b = make_file("b.py", 'role = "admin"\n')
    ca = cand(a, "admin", kind="credential", gens=("G1", "G3"), ident="password")
    cu = cand(a, "admin", gens=("G1",), ident="user", nth=1)
    cb = cand(b, "admin", gens=("G1",), ident="role")
    for c in (ca, cu, cb):
        c.id = -1
    classify([ca, cu, cb], [a, b])
    ca.tier, ca.verdict, ca.verdict_source = "S", "SECRET", "mellum"   # confirmed by Mellum
    spans = decide.finalize([ca, cu, cb], [], {}, [], {a.rel: a, b.rel: b}, RepoProfile())
    assert {(s.file, s.start) for s in spans} == {("a.py", ca.start), ("a.py", cu.start)}


def test_conflict_placeholder_wins():
    a = make_file("a.py", 'token = "REPLACE_ME"\n')
    b = make_file("b.py", 'blob = "REPLACE_ME"\n')
    ca = cand(a, "REPLACE_ME", kind="credential", gens=("G1", "G3"), ident="token")
    cb = cand(b, "REPLACE_ME", gens=("G1",), ident="blob")
    classify([ca, cb], [a, b])
    cb.tier, cb.verdict, cb.verdict_source = "S", "SECRET", "mellum"
    spans = decide.finalize([ca, cb], [], {}, [], {a.rel: a, b.rel: b}, RepoProfile())
    assert spans == []


def test_conflict_otherwise_secret_wins():
    """Same file: the confirmed secret wins over a rule that kept another occurrence of the value."""
    secret = "Lw9xQ2mZ7kRt4Vp8"
    a = make_file("a.py", f'password = "{secret}"\nlabel = "{secret}"\n')
    ca = cand(a, secret, kind="credential", gens=("G1", "G3"), ident="password")
    cb = cand(a, secret, gens=("G1",), ident="label", nth=1)
    classify([ca, cb], [a])
    cb.tier, cb.verdict, cb.verdict_source = "N", "SAFE", "rule"
    spans = decide.finalize([ca, cb], [], {}, [], {a.rel: a}, RepoProfile())
    assert {s.start for s in spans} == {ca.start, cb.start}


def test_rule_verdict_in_another_file_stands():
    """Another file: a candidate the rules kept is not flipped by a secret elsewhere (measured on dev:
    cross-file flips caught no additional secret and damaged decoys)."""
    secret = "Lw9xQ2mZ7kRt4Vp8"
    a = make_file("a.py", f'password = "{secret}"\n')
    b = make_file("b.py", f'label = "{secret}"\n')
    ca = cand(a, secret, kind="credential", gens=("G1", "G3"), ident="password")
    cb = cand(b, secret, gens=("G1",), ident="label")
    classify([ca, cb], [a, b])
    cb.tier, cb.verdict, cb.verdict_source = "N", "SAFE", "rule"
    spans = decide.finalize([ca, cb], [], {}, [], {a.rel: a, b.rel: b}, RepoProfile())
    assert {s.file for s in spans} == {"a.py"}


def test_mellum_extras_only_verbatim_and_not_hard_safe():
    fi = make_file("n.md", "Box login: Fz8kQ2mLx9 and token REPLACE_ME here\n", fmt="markdown")
    by = {fi.rel: fi}
    spans = decide.finalize([], [], {}, [("n.md", 1, "Fz8kQ2mLx9"), ("n.md", 1, "REPLACE_ME"),
                                        ("n.md", 1, "NotOnLine99"), ("n.md", 7, "Fz8kQ2mLx9"),
                                        ("other.md", 1, "x"), ("n.md", 1, "login")], by, RepoProfile())
    assert [s.value for s in spans] == ["Fz8kQ2mLx9"]


def test_mellum_extra_never_masks_a_key():
    fi = make_file("c.yaml", "db_password: Fz8kQ2mLx9\n", fmt="yaml")
    spans = decide.finalize([], [], {}, [("c.yaml", 1, "db_password")], {fi.rel: fi}, RepoProfile())
    assert spans == []


def test_host_spans_cover_whole_hostname_only():
    fi = make_file("n.conf", "server cache-01.orders.internal:6379 backup;\n", fmt="conf")
    c = cand(fi, "cache-01.orders.internal:6379", kind="host", gens=("G10",), role="config_value")
    classify([c], [fi])
    spans = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile())
    assert [s.value for s in spans] == ["cache-01.orders.internal"]
    assert fi.text[spans[0].start:spans[0].end] == "cache-01.orders.internal"


def test_mask_span_copies_candidate_fields():
    fi = make_file("c.py", 'password = "q8vNz2LkT0wRx4"\n')
    c = cand(fi, "q8vNz2LkT0wRx4", kind="credential", gens=("G1", "G3"), ident="password", raw=True)
    classify([c], [fi])
    (sp,) = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile())
    assert (sp.file, sp.start, sp.end, sp.value, sp.quote, sp.raw, sp.syntax_role) == \
        ("c.py", c.start, c.end, c.value, '"', True, "string_literal")
    assert "\n" not in sp.value


def test_finalize_survives_internal_errors(monkeypatch):
    fi, c = _grey()
    classify([c], [fi])
    monkeypatch.setattr(decide, "_value_conflicts", lambda cands: 1 / 0)
    spans = decide.finalize([c], [], {}, [], {fi.rel: fi}, RepoProfile())
    assert [s.value for s in spans] == [c.value]


# ------------------------------------------------------------------------------------------------- clustering

def test_every_hard_candidate_in_exactly_one_cluster_sorted_by_priority():
    a = make_file("a.py", "".join(f'item{i} = "Rk{i:02d}vLq7.Xt3m_Wz8pNc4b"\n' for i in range(5)))
    b = make_file("b.yaml", "vendor_blob: Qp7Zx2Lm.9Kt4_Wv8Rn3Bc\nother: 9Zq7Wm3K.p1Xv5_Ln8Rt2YbHcd\n", fmt="yaml")
    cs = [cand(a, f"Rk{i:02d}vLq7.Xt3m_Wz8pNc4b", gens=("G1", "G5"), ident=f"item{i}") for i in range(5)]
    cs += [cand(b, "Qp7Zx2Lm.9Kt4_Wv8Rn3Bc", gens=("G1", "G5"), role="config_value", ident="vendor_blob"),
           cand(b, "9Zq7Wm3K.p1Xv5_Ln8Rt2YbHcd", gens=("G1", "G5"), role="config_value", ident="other")]
    classify(cs, [a, b])
    hard = [c for c in cs if c.tier == "H"]
    assert len(hard) == len(cs)
    clusters = cluster.build(hard, {a.rel: a, b.rel: b})
    members = [m for cl in clusters for m in cl.members]
    assert sorted(members) == sorted(c.id for c in hard)
    assert len({cl.key for cl in clusters}) == len(clusters)
    assert [cl.priority for cl in clusters] == sorted((cl.priority for cl in clusters), reverse=True)
    assert clusters[0].members == [c.id for c in cs[:5]]
    for cl in clusters:
        assert 1 <= len(cl.representatives) <= 3
        assert len({cs[r].value for r in cl.representatives}) == len(cl.representatives)


def test_mixed_value_forms_split_clusters():
    fi = make_file("m.py", 'k = "Rk29vLq7.Xt3m_Wz8pNc4b"\nk = "4c1e8a2f9b07d36e5a4c8b1f2e9d07a6"\n')
    a = cand(fi, "Rk29vLq7.Xt3m_Wz8pNc4b", ident="k")
    b = cand(fi, "4c1e8a2f9b07d36e5a4c8b1f2e9d07a6", ident="k")
    a.id, b.id = 0, 1
    a.tier = b.tier = "H"
    assert len(cluster.build([a, b], {fi.rel: fi})) == 2


def test_testvector_files_cluster_across_files():
    fs = [make_file(f"v{i}.txt", "sesame = 7f3a9c1e5b2d8f4a6c0e1b3d5f7a9c2e\n", fmt="text", testvector=True)
          for i in range(2)]
    cs = [cand(f, "7f3a9c1e5b2d8f4a6c0e1b3d5f7a9c2e", role="config_value", ident="sesame") for f in fs]
    for i, c in enumerate(cs):
        c.id, c.tier = i, "H"
    assert len(cluster.build(cs, {f.rel: f for f in fs})) == 1


def test_homogeneous_large_cluster_follows_clear_rule_result():
    lines = "".join(f"Key = {i:02d}f3a9c1e5b2d8f4a6c0e1b3d5f7a9c\n" for i in range(25))
    fi = make_file("vec.txt", lines, fmt="text", testvector=True)
    cs = [cand(fi, f"{i:02d}f3a9c1e5b2d8f4a6c0e1b3d5f7a9c", role="config_value", ident="Key") for i in range(25)]
    classify(cs, [fi])
    assert all(c.tier == "S" for c in cs)


@pytest.mark.parametrize("n", [0, 1])
def test_build_handles_small_inputs(n):
    fi, c = _grey()
    c.id, c.tier = 0, "H"
    assert len(cluster.build([c][:n], {fi.rel: fi})) == n
