"""A failed detector must not silently publish the input. All credentials below are invented for these tests.

Faults injected: detector crash, expired deadline, generator error confined to one file, audit failure
(transient and persistent), classifier / decide crash, fallback failure. After each fault the default mode
must exit 0 with both invented credentials absent from the output and an exact restore; GATEWAY_STRICT=1
must give either the same protected result or a non-zero exit with nothing published.
"""
from __future__ import annotations

import json
import time

import pytest

from airgap import audit, cli, io as aio, pipeline, restore
from airgap.util import Deadline

# invented values: a keyword-assigned password in Python and a prefixed token in an env file
CRED_A = "Qw7zT2mVx9LpR4kN"
CRED_B = "ghp_" + "Zr4Tq8Wm2Xv6Yn1Kb5Lc9Hd3Jf7Gs0Pa2Ue4"
CREDS = (CRED_A.encode(), CRED_B.encode())


def _repo(root):
    src = root / "in"
    (src / "app").mkdir(parents=True)
    (src / "app" / "settings.py").write_bytes(
        b'import os\n\nDEBUG = False\nDB_PASSWORD = "' + CRED_A.encode() + b'"\nPORT = 5432\n')
    (src / "deploy.env").write_bytes(b"# deploy settings\nREGION=eu-central-1\nGITHUB_TOKEN=" + CRED_B.encode()
                                     + b"\n")
    return src


def _sanitize(src, root, tag, strict, monkeypatch, **kw):
    if strict:
        monkeypatch.setenv("GATEWAY_STRICT", "1")
    else:
        monkeypatch.delenv("GATEWAY_STRICT", raising=False)
    out, mp = root / f"o_{tag}", root / f"m_{tag}.json"
    code = cli.main(["sanitize", "--in", str(src), "--out", str(out), "--map", str(mp)], **kw)
    return code, out, mp


def _assert_protected(src, out, mp, root, tag):
    for rel, p in aio.list_files(src):
        data = (out / rel).read_bytes()
        for c in CREDS:
            assert c not in data, (tag, rel)
    rdir = root / f"r_{tag}"
    restore.restore(out, rdir, mp)
    for rel, p in aio.list_files(src):
        assert (rdir / rel).read_bytes() == open(p, "rb").read()


def _check(src, root, tag, monkeypatch):
    """Default: exit 0 + protected. Strict: protected with exit 0, or non-zero with nothing published."""
    code, out, mp = _sanitize(src, root, tag, False, monkeypatch)
    assert code == 0
    _assert_protected(src, out, mp, root, tag)
    code, out, mp = _sanitize(src, root, tag + "_strict", True, monkeypatch)
    if code == 0:
        _assert_protected(src, out, mp, root, tag + "_strict")
    else:
        assert not mp.exists() and not (out.exists() and any(out.rglob("*")))


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for k in ("GATEWAY_DETECTOR", "GATEWAY_STRICT", "MELLUM_KEY", "GATEWAY_PLACEHOLDER"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GATEWAY_SEED", "failure-path")


def test_normal_run_masks_both(tmp_path, monkeypatch):
    src = _repo(tmp_path)
    _check(src, tmp_path, "normal", monkeypatch)


def test_detector_crash(tmp_path, monkeypatch, capsys):
    def boom(files, deadline, judge=None, progress=None):
        raise RuntimeError("boom " + CRED_A)

    monkeypatch.setattr(pipeline, "detect", boom)
    src = _repo(tmp_path)
    _check(src, tmp_path, "crash", monkeypatch)
    stats = cli.run_sanitize(src, tmp_path / "o_s", tmp_path / "m_s.json")
    assert stats["outcome"] == "failed" and stats["unfinished"] == 2 and stats["fallback_spans"] >= 2
    err = capsys.readouterr().err
    assert "outcome=failed" in err and CRED_A not in err and CRED_B not in err     # counters only, no values


def test_detector_returns_garbage_is_not_an_empty_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "detect", lambda files, deadline, judge=None, progress=None: None)
    src = _repo(tmp_path)
    _check(src, tmp_path, "none", monkeypatch)


@pytest.mark.parametrize("strict", [False, True])
def test_expired_deadline(tmp_path, monkeypatch, strict):
    """The detector misses the finalisation time: run_sanitize (cli.main would os._exit with the worker still running)."""
    monkeypatch.setattr(pipeline, "detect", lambda files, deadline, judge=None, progress=None: time.sleep(20))
    if strict:
        monkeypatch.setenv("GATEWAY_STRICT", "1")
    src = _repo(tmp_path)
    t = time.monotonic()
    stats = cli.run_sanitize(src, tmp_path / "o", tmp_path / "m.json", deadline=Deadline(t0=time.monotonic() - 249.5))
    assert time.monotonic() - t < 10
    assert stats["outcome"] == "timed_out" and stats["detector_timeout"]
    if stats["refused"]:
        assert strict and not (tmp_path / "m.json").exists()
    else:
        _assert_protected(src, tmp_path / "o", tmp_path / "m.json", tmp_path, f"dl{strict}")


def test_expired_deadline_real_pipeline(tmp_path, monkeypatch):
    src = _repo(tmp_path)
    stats = cli.run_sanitize(src, tmp_path / "o", tmp_path / "m.json", deadline=Deadline(t0=time.monotonic() - 251))
    assert stats["outcome"] in ("timed_out", "completed")
    _assert_protected(src, tmp_path / "o", tmp_path / "m.json", tmp_path, "dlreal")


def test_generator_error_confined_to_one_file(tmp_path, monkeypatch):
    from airgap import candidates
    real = candidates.generate

    def flaky(fi, tokens):
        if fi.rel.endswith(".env"):
            raise ValueError("generator bug")
        return real(fi, tokens)

    monkeypatch.setattr(candidates, "generate", flaky)
    src = _repo(tmp_path)
    _check(src, tmp_path, "gen", monkeypatch)
    stats = cli.run_sanitize(src, tmp_path / "o_s", tmp_path / "m_s.json")
    assert stats["outcome"] == "failed" and stats["unfinished"] == 1 and stats["unprotected"] == 0


def test_rules_crash_degrades_per_file(tmp_path, monkeypatch):
    from airgap import rules
    real = rules.classify

    def flaky(cands, files, profile):
        if any(c.file.endswith(".py") for c in cands):
            raise KeyError("rules bug")
        return real(cands, files, profile)

    monkeypatch.setattr(rules, "classify", flaky)
    src = _repo(tmp_path)
    _check(src, tmp_path, "rules", monkeypatch)
    res = pipeline.detect(aio.read_repo(src), Deadline())
    assert res.outcome == "failed" and res.unfinished == {"app/settings.py"} and "rules" in res.stages_failed


def test_decide_crash(tmp_path, monkeypatch):
    from airgap import decide

    def boom(*a, **k):
        raise RuntimeError("decide bug")

    monkeypatch.setattr(decide, "finalize", boom)
    src = _repo(tmp_path)
    _check(src, tmp_path, "decide", monkeypatch)
    res = pipeline.detect(aio.read_repo(src), Deadline())
    assert "decide" in res.stages_failed


def test_transient_audit_failure_retags_the_file(tmp_path, monkeypatch):
    real = audit._build
    seen = set()

    def flaky(fi, lst):
        if fi.rel not in seen:
            seen.add(fi.rel)
            raise RuntimeError("build bug")
        return real(fi, lst)

    monkeypatch.setattr(audit, "_build", flaky)
    src = _repo(tmp_path)
    code, out, mp = _sanitize(src, tmp_path, "audit", False, monkeypatch)
    assert code == 0
    _assert_protected(src, out, mp, tmp_path, "audit")
    assert all(k.startswith("AG_") for k in json.loads(mp.read_text()))      # tag style after the failure
    seen.clear()
    code, out, mp = _sanitize(src, tmp_path, "audit_strict", True, monkeypatch)
    assert code == 0
    _assert_protected(src, out, mp, tmp_path, "audit_strict")


def test_persistent_audit_failure(tmp_path, monkeypatch):
    real = audit._build

    def broken(fi, lst):
        if fi.rel.endswith(".py"):
            raise RuntimeError("build bug")
        return real(fi, lst)

    monkeypatch.setattr(audit, "_build", broken)
    src = _repo(tmp_path)
    # default: exit 0, the broken file is copied unchanged and reported, the other one stays protected
    code, out, mp = _sanitize(src, tmp_path, "pa", False, monkeypatch)
    assert code == 0
    assert CRED_B.encode() not in (out / "deploy.env").read_bytes()
    stats = cli.run_sanitize(src, tmp_path / "o_s", tmp_path / "m_s.json")
    assert stats["mode"] == "unprotected" and stats["unprotected"] == 1 and not stats["refused"]
    restore.restore(out, tmp_path / "r_pa", mp)
    for rel, p in aio.list_files(src):
        assert (tmp_path / "r_pa" / rel).read_bytes() == open(p, "rb").read()
    # strict: non-zero and nothing published
    code, out, mp = _sanitize(src, tmp_path, "pa_strict", True, monkeypatch)
    assert code == cli.STRICT_EXIT
    assert not mp.exists() and not out.exists()


def test_fallback_failure(tmp_path, monkeypatch):
    def boom(files, deadline, judge=None, progress=None):
        raise RuntimeError("boom")

    def fb_boom(fi, plain):
        raise RuntimeError("fallback bug")

    monkeypatch.setattr(pipeline, "detect", boom)
    monkeypatch.setattr(cli, "_fb_file", fb_boom)
    src = _repo(tmp_path)
    code, out, mp = _sanitize(src, tmp_path, "fb", False, monkeypatch)
    assert code == 0 and json.loads(mp.read_text()) == {}        # copied unchanged, logged as unprotected
    stats = cli.run_sanitize(src, tmp_path / "o_s", tmp_path / "m_s.json")
    assert stats["mode"] == "unprotected" and stats["unprotected"] == 2
    code, out, mp = _sanitize(src, tmp_path, "fb_strict", True, monkeypatch)
    assert code == cli.STRICT_EXIT and not mp.exists() and not out.exists()


def test_sanitize_exception_retries_with_fallback(tmp_path, monkeypatch):
    calls = {"n": 0}
    real = cli._normalize

    def flaky(spans, by_rel, unprotected):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("unexpected")
        return real(spans, by_rel, unprotected)

    monkeypatch.setattr(cli, "_normalize", flaky)
    src = _repo(tmp_path)
    code, out, mp = _sanitize(src, tmp_path, "retry", False, monkeypatch)
    assert code == 0
    _assert_protected(src, out, mp, tmp_path, "retry")


def test_clean_repo_zero_findings(tmp_path, monkeypatch):
    src = tmp_path / "in"
    src.mkdir()
    (src / "README.md").write_bytes(b"# Demo\n\nA tiny example project.\n")
    (src / "main.py").write_bytes(b"def add(a, b):\n    return a + b\n\nprint(add(1, 2))\n")
    for strict in (False, True):
        code, out, mp = _sanitize(src, tmp_path, f"clean{strict}", strict, monkeypatch)
        assert code == 0 and json.loads(mp.read_text()) == {}
        for rel, p in aio.list_files(src):
            assert (out / rel).read_bytes() == open(p, "rb").read()
    stats = cli.run_sanitize(src, tmp_path / "o_s", tmp_path / "m_s.json")
    assert stats["outcome"] == "completed" and stats["unfinished"] == 0 and stats["mode"] == "normal"


def test_fallback_scanner_patterns():
    """The fallback alone: prefixes, keyword assignments, URL credentials, PEM bodies; code references kept."""
    body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0MjQy"
    text = ("token = get_token()\n"
            'api_key = "Hx8Lm2Qp7Rt4Vz9W"\n'
            "url = 'postgres://svc:Pq9wL2xZr7Tb@db.internal:5432/x'\n"
            "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----\n"
            "aws = 'AKIA" + "Q7RZ2LXW4MTN8KVP'\n")
    fi = aio.make_fileinfo("x.py", text.encode())
    spans, failed = cli._fallback_scan([fi], 5.0)
    vals = {s.value for s in spans}
    assert not failed
    assert {"Hx8Lm2Qp7Rt4Vz9W", "Pq9wL2xZr7Tb", body, "AKIAQ7RZ2LXW4MTN8KVP"} <= vals
    assert "get_token()" not in vals and not any("get_token" in v for v in vals)


def test_fallback_time_cap_marks_rest_unscanned():
    fis = [aio.make_fileinfo(f"f{i}.txt", b"password = Zx81Kq2Lm9Vb\n" * (i + 1)) for i in range(3)]
    spans, failed = cli._fallback_scan(fis, 0.0)
    assert failed == {f.rel for f in fis} and not spans
