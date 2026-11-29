"""Round 6 / C2: vendor ids and private-zone hosts. All hosts, ids and values are invented; none comes from
bench/dev."""
from __future__ import annotations

import pytest

from airgap import pipeline, rules
from airgap.model import RepoProfile
from test_rules_util import make_file


def _run(rel, text, fmt="code", role="source"):
    fi = make_file(rel, text, fmt=fmt, role=role)
    cands = pipeline.gather([fi])
    for i, c in enumerate(cands):
        c.id = i
    rules.classify(cands, {fi.rel: fi}, RepoProfile())
    return cands


def _verdict(cands, value, kind=None):
    hit = [c for c in cands if c.value == value and (kind is None or c.kind == kind)]
    assert hit, [(c.kind, c.value) for c in cands]
    return hit[0]


# ---- a deep host name under a TLD that no public DNS serves: a private zone's endpoint ------------------------

@pytest.mark.parametrize("line,host", [
    ('logo = "https://qvzrtk-plmw.r4.lantern.qzx/static/logo.png"\n', "qvzrtk-plmw.r4.lantern.qzx"),
    ('BASE = "http://ingest.eu2.orbit.grid.zzk:8443/v1"\n', "ingest.eu2.orbit.grid.zzk"),
])
def test_deep_url_host_under_private_tld_is_masked(line, host):
    c = _verdict(_run("conf/app.py", line), host, kind="host")
    assert c.verdict == "SECRET" and c.tier == "S", c.evidence


@pytest.mark.parametrize("line,host", [
    ('remote = "https://only.for.this.mirror.url/pkg"\n', "only.for.this.mirror.url"),   # stand-in words
    ('remote = "https://repo.acme.com.git"\n', "repo.acme.com.git"),                      # a domain + suffix
    ('remote = "https://build.box.qzx/"\n', "build.box.qzx"),                             # three labels
    ('target = "https://my.build.box.qzx/"\n', "my.build.box.qzx"),                       # stand-in word "my"
])
def test_stand_in_or_short_private_tld_host_stays(line, host):
    c = _verdict(_run("conf/app.py", line), host, kind="host")
    assert c.verdict == "SAFE", c.evidence


def test_reverse_dns_class_name_after_slashes_is_not_masked():
    text = 'ext = "xmlns:x=\\"http://com.acme.render.pdf.PlainExtension\\""\n'
    cands = _run("src/Render.java", text)
    assert not any(r == "secret:private_dns_url_host" for c in cands for r, _ in c.evidence), \
        [(c.value, c.evidence) for c in cands]


def test_deep_private_tld_name_outside_url_stays():
    c = _verdict(_run("src/mod.py", 'name = "alpha.beta.gamma.qzx"\n'), "alpha.beta.gamma.qzx")
    assert not any(r == "secret:private_dns_url_host" for r, _ in c.evidence), c.evidence


# ---- the AWS key-id shape under an id field name --------------------------------------------------------------

def test_aws_key_id_shape_under_user_id_is_masked():
    c = _verdict(_run("docs/sample.json", '{"userId": "QWERT7ZXCV2BNMLKJHGFD"}\n', fmt="json"),
                 "QWERT7ZXCV2BNMLKJHGFD")
    assert c.verdict == "SECRET" and ("aws_key_id_shape", 4) in c.evidence, c.evidence


@pytest.mark.parametrize("value", ["qwert7zxcv2bnmlkjhgfd", "QWERT7ZXCV2BNMLKJ", "Qwert7Zxcv2Bnmlkjhgfd9"])
def test_other_random_ids_keep_the_metadata_penalty(value):
    c = _verdict(_run("docs/sample.json", '{"userId": "%s"}\n' % value, fmt="json"), value)
    assert not any(r == "aws_key_id_shape" for r, _ in c.evidence), c.evidence
