"""T2 property-based tests (hypothesis) and CLI contract tests for the integrity core. All values invented."""
from __future__ import annotations

import json
import keyword
import os
import time

from hypothesis import HealthCheck, given, settings, strategies as st

from airgap import audit, cli, io as aio, restore, spans, surrogates
from airgap.model import MaskSpan
from airgap.util import Deadline

SETTINGS = settings(max_examples=60, deadline=None, suppress_health_check=list(HealthCheck))

chunk = st.one_of(
    st.binary(max_size=40),
    st.sampled_from([b"\r\n", b"\r", b"\n", b"\xef\xbb\xbf", b"\x00", b"\xff\xfe", b"\\", b'"', b"\\x4", b"\\u00"]),
    st.text(alphabet="abcXYZ019_-=:.@ \tä中", max_size=30).map(lambda t: t.encode()),
)
file_bytes = st.lists(chunk, max_size=12).map(b"".join)


@st.composite
def repo_and_spans(draw):
    n = draw(st.integers(1, 4))
    files = []
    for i in range(n):
        raw = draw(file_bytes)
        if draw(st.booleans()) and draw(st.booleans()):
            raw = raw + b"Q" * draw(st.integers(0, 30000))         # occasionally a huge line
        files.append(aio.make_fileinfo(f"d{i % 2}/f{i}.{draw(st.sampled_from(['txt', 'py', 'json', 'yml']))}", raw))
    sp = []
    for f in files:
        if not f.text:
            continue
        for _ in range(draw(st.integers(0, 6))):
            a = draw(st.integers(0, len(f.text)))
            b = draw(st.integers(a, min(len(f.text), a + 40)))
            sp.append(MaskSpan(f.rel, a, b, f.text[a:b], quote=draw(st.sampled_from(["", '"'])),
                               kind=draw(st.sampled_from(["generic", "ip", "host", "email", "person", "token"]))))
    return files, sp


@SETTINGS
@given(repo_and_spans(), st.sampled_from(["fps", "tag"]))
def test_roundtrip_lines_uniqueness(case, style):
    files, raw_spans = case
    os.environ["GATEWAY_PLACEHOLDER"] = style
    try:
        by = {f.rel: f for f in files}
        sb = spans.normalize(raw_spans, by)
        for rel, lst in sb.items():
            text = by[rel].text
            prev = -1
            for sp in lst:
                assert "\n" not in sp.value and "\r" not in sp.value and sp.value == text[sp.start:sp.end]
                assert sp.start > prev
                prev = sp.end
        fac = surrogates.Factory(files, seed="p")
        outputs, mapping = audit.apply(files, sb, fac)
    finally:
        os.environ.pop("GATEWAY_PLACEHOLDER", None)
    assert set(outputs) == {f.rel for f in files}
    # bijective mapping, JSON-safe
    assert len(set(mapping.values())) == len(mapping)
    assert json.loads(json.dumps(mapping, ensure_ascii=True)) == mapping
    keys = list(mapping)
    for k in keys:
        assert not any(k != o and k in o for o in keys)
    m = restore.Matcher(mapping)
    for f in files:
        out = outputs[f.rel]
        assert out.count(b"\n") == f.raw.count(b"\n")
        assert aio.encode(m.sub(aio.decode(out), mapping)[0]) == f.raw
        for k in keys:
            assert k not in f.text


# ----------------------------------------------------------------------------- parse preservation

ident = st.from_regex(r"[a-z][a-z0-9_]{0,8}", fullmatch=True).filter(lambda k: not keyword.iskeyword(k)
                                                                    and k not in ("true", "false", "null"))
lit = st.text(alphabet="abcdefXYZ0123456789!#%&*+-./:=?@^_~ ", min_size=1, max_size=24)


@st.composite
def structured(draw):
    pairs = draw(st.lists(st.tuples(ident, lit), min_size=1, max_size=6, unique_by=lambda p: p[0]))
    fmt = draw(st.sampled_from(["py", "json", "yaml", "toml"]))
    if fmt == "py":
        text = "".join(f"{k} = {json.dumps(v)}\n" for k, v in pairs)
    elif fmt == "json":
        text = json.dumps(dict(pairs), indent=1) + "\n"
    elif fmt == "yaml":
        text = "".join(f"{k}: {json.dumps(v)}\n" for k, v in pairs)
    else:
        text = "[main]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in pairs)
    f = aio.make_fileinfo(f"c.{'yml' if fmt == 'yaml' else fmt}", text.encode())
    sp = []
    for k, v in pairs:
        enc = json.dumps(v)
        line_start = text.index(f"{k}" if fmt != "json" else f'"{k}"')
        i = text.index(enc, line_start)
        mode = draw(st.sampled_from(["inner", "with_quotes", "key", "partial"]))
        if mode == "inner":
            sp.append(MaskSpan(f.rel, i + 1, i + len(enc) - 1, "", quote='"'))
        elif mode == "with_quotes":
            sp.append(MaskSpan(f.rel, i, i + len(enc), "", quote=""))
        elif mode == "key":
            sp.append(MaskSpan(f.rel, line_start, line_start + len(k) + (2 if fmt == "json" else 0), ""))
        else:
            a = draw(st.integers(i, i + len(enc)))
            sp.append(MaskSpan(f.rel, a, draw(st.integers(a, i + len(enc) + 1)), "", quote='"'))
    return f, sp


@SETTINGS
@given(structured())
def test_parse_preserved(case):
    f, raw_spans = case
    assert audit.parses(audit.ext_of(f.rel), f.text)
    sb = spans.normalize(raw_spans, {f.rel: f})
    outputs, mapping = audit.apply([f], sb, surrogates.Factory([f], seed="q"))
    out = outputs[f.rel].decode("utf-8", "replace")
    m = restore.Matcher(mapping)
    zeroed = m.sub(out, {k: "0" for k in mapping})[0]
    assert audit.parses(audit.ext_of(f.rel), zeroed), (f.text, zeroed)
    assert aio.encode(m.sub(aio.decode(outputs[f.rel]), mapping)[0]) == f.raw


# ----------------------------------------------------------------------------- CLI contract


def _mk_repo(root):
    src = root / "in"
    (src / "sub dir").mkdir(parents=True)
    (src / ".env").write_bytes(b"API_TOKEN=Rk81mZq0Lw77\n")
    (src / "sub dir" / "c.py").write_bytes(b'\xef\xbb\xbfpw = "Rk81mZq0Lw77"\r\nx = 1\r\n')
    (src / "e.bin").write_bytes(b"\x00\x01Rk8")
    (src / "empty.txt").write_bytes(b"")
    (src / "bad.txt").write_bytes(b"\xff\xfe broken \xc3( utf8\rlone cr")
    return src


def test_cli_empty_detector_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEWAY_DETECTOR", "none")
    src = _mk_repo(tmp_path)
    assert cli.main(["sanitize", "--in", str(src), "--out", str(tmp_path / "o"), "--map", str(tmp_path / "m.json")]) == 0
    assert json.loads((tmp_path / "m.json").read_text()) == {}
    assert cli.main(["restore", "--in", str(tmp_path / "o"), "--map", str(tmp_path / "m.json"),
                     "--out", str(tmp_path / "r")]) == 0
    for rel, p in aio.list_files(src):
        assert (tmp_path / "o" / rel).read_bytes() == open(p, "rb").read()
        assert (tmp_path / "r" / rel).read_bytes() == open(p, "rb").read()


def test_cli_with_fake_detector(tmp_path, monkeypatch):
    from airgap import pipeline
    monkeypatch.delenv("GATEWAY_DETECTOR", raising=False)

    def fake_detect(files, deadline, judge=None):
        out = []
        for f in files:
            i = f.text.find("Rk81mZq0Lw77")
            if i >= 0 and not f.binary:
                out.append(MaskSpan(f.rel, i, i + 12, "Rk81mZq0Lw77", kind="token"))
        return out

    monkeypatch.setattr(pipeline, "detect", fake_detect)
    src = _mk_repo(tmp_path)
    stats = cli.run_sanitize(src, tmp_path / "o", tmp_path / "m.json")
    mapping = json.loads((tmp_path / "m.json").read_text())
    assert list(mapping.values()) == ["Rk81mZq0Lw77"] and stats["values"] == 1
    assert b"Rk81mZq0Lw77" not in (tmp_path / "o" / ".env").read_bytes()
    assert (tmp_path / "o" / "sub dir" / "c.py").read_bytes().count(b"\r\n") == 2
    restore.restore(tmp_path / "o", tmp_path / "r", tmp_path / "m.json")
    for rel, p in aio.list_files(src):
        assert (tmp_path / "r" / rel).read_bytes() == open(p, "rb").read()


def test_cli_detector_timeout_and_crash(tmp_path, monkeypatch):
    from airgap import pipeline
    monkeypatch.delenv("GATEWAY_DETECTOR", raising=False)
    monkeypatch.setattr(pipeline, "detect", lambda files, deadline, judge=None: time.sleep(30))
    src = _mk_repo(tmp_path)
    t = time.monotonic()
    stats = cli.run_sanitize(src, tmp_path / "o", tmp_path / "m.json",
                             deadline=Deadline(t0=time.monotonic() - 249.0))
    assert time.monotonic() - t < 10 and stats["detector_timeout"]
    # a missed deadline is not an empty finding: the fallback scanner still masks the credential
    assert stats["outcome"] == "timed_out" and stats["unprotected"] == 0
    assert list(json.loads((tmp_path / "m.json").read_text()).values()) == ["Rk81mZq0Lw77"]
    assert b"Rk81mZq0Lw77" not in (tmp_path / "o" / ".env").read_bytes()

    def boom(files, deadline, judge=None):
        raise RuntimeError("secret value must not be logged")

    monkeypatch.setattr(pipeline, "detect", boom)
    stats = cli.run_sanitize(src, tmp_path / "o2", tmp_path / "m2.json")
    assert (tmp_path / "o2" / ".env").exists() and stats["outcome"] == "failed" and stats["values"] == 1
    assert b"Rk81mZq0Lw77" not in (tmp_path / "o2" / ".env").read_bytes()
    restore.restore(tmp_path / "o2", tmp_path / "r2", tmp_path / "m2.json")
    for rel, p in aio.list_files(src):
        assert (tmp_path / "r2" / rel).read_bytes() == open(p, "rb").read()


def test_cli_bad_args():
    import pytest
    with pytest.raises(SystemExit) as e:
        cli.main(["sanitize", "--in", "x"])
    assert e.value.code == 2
