"""Only over-long lines get the reduced treatment; the rest of the file is lexed and scanned normally."""
import time
import unicodedata

import pytest

from airgap import candidates, filetypes, lexers
from test_lexers_helpers import mk


def cands(rel, text):
    fi = mk(rel, text)
    toks = lexers.lex(fi)
    return fi, candidates.generate(fi, toks)


def found(fi, cs):
    return {(fi.text[c.start:c.end], c.kind) for c in cs}


def fixture(pad, filler="a"):
    return ("name: svc\npassword: Zq7xK2mPw9\nhost_before: 10.40.7.9\nmail_before: ops.lead@acme-test.org\n"
            f"blob: {filler * pad}\n"
            "host_after: 192.168.44.17\nmail_after: night.owl@acme-test.org\napi_key: Vt5nB8cLq2Xw9Rz\n")


@pytest.mark.parametrize("pad", [19_800, 20_100, 60_000])
def test_other_lines_scanned_below_and_above_threshold(pad):
    fi, cs = cands("deploy.yaml", fixture(pad))
    assert not fi.restricted
    got = found(fi, cs)
    for want in (("10.40.7.9", "ip"), ("192.168.44.17", "ip"), ("ops.lead@acme-test.org", "email"),
                 ("night.owl@acme-test.org", "email"), ("Zq7xK2mPw9", "credential"),
                 ("Vt5nB8cLq2Xw9Rz", "credential")):
        assert want in got, (pad, want)


def test_threshold_is_per_line_and_results_do_not_jump():
    a = found(*cands("deploy.yaml", fixture(19_800)))
    b = found(*cands("deploy.yaml", fixture(20_100)))
    small = lambda s: {x for x in s if len(x[0]) < 200}      # noqa: E731 - the blob itself differs
    assert small(a) == small(b)


def test_long_line_gets_reduced_treatment():
    secret = "ghp_" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
    text = "a: 1\nb: " + "x " * 11_000 + secret + " tail\nc: 10.1.2.3\n"
    fi, cs = cands("blob.yaml", text)
    spans = filetypes.long_line_spans(fi)
    assert len(spans) == 1
    got = found(fi, cs)
    assert (secret, "token") in got            # G2 still runs on the over-long line
    assert ("10.1.2.3", "ip") in got
    assert not any(c.generators & {"G10", "G11"} and spans[0][0] <= c.start < spans[0][1] for c in cs)


def test_view_offsets_are_preserved():
    text = "k: v\nbig: " + "z" * 25_000 + "\nlast: w\r\nend\n"
    fi = mk("a.yaml", text)
    spans = filetypes.long_line_spans(fi)
    v = filetypes.view_without_long(fi, spans)
    o = filetypes.view_only_long(fi, spans)
    assert len(v.text) == len(o.text) == len(text) and v.line_starts == fi.line_starts
    assert v.text.count("\n") == text.count("\n") and v.text.count("\r") == text.count("\r")
    a, b = spans[0]
    assert v.text[a:b] == " " * (b - a) and v.text[:a] == text[:a] and v.text[b:] == text[b:]
    assert o.text[a:b] == text[a:b] and o.text[:a].strip() == "" and o.restricted and not v.restricted


def test_whole_file_restriction_only_over_5mb():
    fi = mk("huge.txt", "a\n" * 2_600_000)
    assert fi.restricted and lexers.lex(fi) == []
    assert candidates.generate(fi, []) is not None


@pytest.mark.parametrize("rel", ["a.yaml", "a.json", "a.env", "a.py", "a.ini", "a.toml", "a.md", "a.xml", "a.sh",
                                 "a.csv", "a.conf", "Dockerfile", "a.properties", "a.hcl"])
def test_every_format_handles_long_line_fast(rel):
    long_ = "q" * 700_000
    texts = {
        "a.json": '{"a": "' + long_ + '",\n "ip": "10.2.3.4",\n "pw": "Zq7xK2mPw9"}\n',
        "a.py": "x = '" + long_ + "'\nip = '10.2.3.4'\npw = 'Zq7xK2mPw9'\n",
    }
    text = texts.get(rel, f"a = {long_}\nip = 10.2.3.4\npw = Zq7xK2mPw9\n")
    t0 = time.time()
    fi, cs = cands(rel, text)
    assert time.time() - t0 < 6
    assert ("10.2.3.4", "ip") in found(fi, cs), rel


def test_700k_line_time_and_one_giant_line_file():
    t0 = time.time()
    fi, cs = cands("m.js", "var a=" + ";".join(f"f('k{i}','v{i}')" for i in range(60_000)) + ";\n")
    assert time.time() - t0 < 6
    fi = mk("one.json", '{"x": "' + "y" * 700_000 + '"}')
    t0 = time.time()
    assert lexers.lex(fi) == [] and time.time() - t0 < 3


def test_format_lexer_failure_falls_back(monkeypatch):
    def boom(fi):
        raise ValueError("x")
    monkeypatch.setattr(lexers, "lex_yaml", boom)
    text = "a: 1\nb: " + "z" * 25_000 + "\nip: 10.9.9.9\n"
    fi, cs = cands("a.yaml", text)
    assert ("10.9.9.9", "ip") in found(fi, cs)
