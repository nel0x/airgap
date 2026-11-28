"""Classes Mellum2 misjudged on a labelled sample; the rules now settle them without a model call. All values are invented."""
from __future__ import annotations

import pytest

from test_rules_util import cand, classify, make_file


@pytest.mark.parametrize("line,value", [("    'password' => 'kqzvbw',\n", "kqzvbw"),
                                        ('db_password = "hrwtqsnl"\n', "hrwtqsnl"),
                                        ('  --data-urlencode "password=xvbnmkd" \\\n', "xvbnmkd")])
def test_short_letter_noise_under_password_is_masked_by_rule(line, value):
    fi = make_file("fixture.php", line)
    c = cand(fi, value, kind="credential", gens=("G1", "G3"), ident="password")
    classify([c], [fi])
    assert c.tier == "S", c.evidence


@pytest.mark.parametrize("value", ["welcome", "letmein", "devpass", "sommer"])
def test_word_under_password_is_not_settled_as_secret_by_noise(value):
    fi = make_file("fixture.php", f"    'password' => '{value}',\n")
    c = cand(fi, value, kind="credential", gens=("G1", "G3"), ident="password")
    classify([c], [fi])
    assert not any(r == "cred_letter_noise" for r, _ in c.evidence), c.evidence


@pytest.mark.parametrize("line,host", [
    ('  "resolved": "https://kibana.velmora-werke.de/pkg/ui-1.0.0.tgz?token=npm_Zk3vQ9mTr7xLp2Wd8HsN5bYc",\n',
     "kibana.velmora-werke.de"),
    ('BROKER_URL = "amqp://worker:Rt7!kLq2zPm9@queue.velmora-werke.de:5672/jobs"\n', "queue.velmora-werke.de"),
])
def test_infra_host_in_url_with_credential_is_secret(line, host):
    fi = make_file("settings.json", line, fmt="json")
    c = cand(fi, host, kind="host", gens=("G10",))
    classify([c], [fi])
    assert c.tier == "S" and c.verdict == "SECRET", c.evidence


@pytest.mark.parametrize("line,host", [
    ('  "resolved": "https://kibana.velmora-werke.de/pkg/ui-1.0.0.tgz",\n', "kibana.velmora-werke.de"),
    ('url = "https://db.velmora-werke.de/export?token=<your-token>"\n', "db.velmora-werke.de"),
])
def test_infra_host_without_real_url_credential_stays_grey(line, host):
    fi = make_file("settings.json", line, fmt="json")
    c = cand(fi, host, kind="host", gens=("G10",))
    classify([c], [fi])
    assert c.tier == "H", c.evidence


# ---- grey-zone classes settled by calibration (class statistics of the tuning folds; values invented)

@pytest.mark.parametrize("line,value,ident", [
    ("vendor_blob: Qp7Zx2Lm9Kt4Wv8Rn3Bc\n", "Qp7Zx2Lm9Kt4Wv8Rn3Bc", "vendor_blob"),
    ('gate_marker = "hT3kV9qLm2ZxW8nB4cR7yPf6"\n', "hT3kV9qLm2ZxW8nB4cR7yPf6", "gate_marker"),
])
def test_random_alnum_key_behind_harmless_name_is_masked_by_rule(line, value, ident):
    fi = make_file("app.yaml", line, fmt="yaml")
    c = cand(fi, value, gens=("G1", "G5"), role="config_value", ident=ident)
    classify([c], [fi])
    assert c.tier == "S", c.evidence


@pytest.mark.parametrize("line,value,ident", [
    ('layer = "9a1f3c5e7b2d4f6a8c0e1b3d5f7a9c2e"\n', "9a1f3c5e7b2d4f6a8c0e1b3d5f7a9c2e", "layer"),
    ('cursor = "dGhpcy1pcy1hLXBhZ2luZy1jdXJzb3ItMDAxNw"\n', "dGhpcy1pcy1hLXBhZ2luZy1jdXJzb3ItMDAxNw", "cursor"),
])
def test_opaque_hex_or_base64_behind_harmless_name_is_kept(line, value, ident):
    fi = make_file("state.py", line)
    c = cand(fi, value, gens=("G1", "G5"), ident=ident)
    classify([c], [fi])
    assert c.tier == "N", c.evidence


@pytest.mark.parametrize("line,value", [("token_ttl = 86400\n", "86400"), ('password_min_length: "12"\n', "12")])
def test_number_under_credential_name_is_kept(line, value):
    fi = make_file("limits.yaml", line, fmt="yaml")
    c = cand(fi, value, kind="credential", gens=("G1", "G3"), role="config_value", ident=line.split()[0].rstrip(":="))
    classify([c], [fi])
    assert c.tier == "N", c.evidence


def test_public_ip_without_ownership_signal_is_kept():
    fi = make_file("notes.md", "The crawler was seen from 84.200.69.80 last week.\n", fmt="markdown")
    c = cand(fi, "84.200.69.80", kind="ip", gens=("G10",), role="prose")
    classify([c], [fi])
    assert c.tier == "N", c.evidence


def _pipeline_cands(rel: str, text: str):
    from airgap import io as aio, pipeline, profile, rules
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {fi.rel: fi}, profile.build([fi]))
    return cands


@pytest.mark.parametrize("rel,text", [
    ("deploy/nginx.conf", "upstream api {\n    server queue-broker.fenwick-ops.io:8443;\n}\n"),
    ("deploy/stack.yml", "services:\n  api:\n    environment:\n      CACHE_HOST: redis-cache.fenwick-ops.io\n"),
])
def test_infra_host_in_deployment_file_is_masked_by_rule(rel, text):
    hosts = [c for c in _pipeline_cands(rel, text) if c.value.endswith("fenwick-ops.io") and c.kind == "host"]
    assert hosts and all(c.tier == "S" for c in hosts), [(c.tier, c.evidence) for c in hosts]


def test_infra_host_in_test_code_stays_grey():
    text = 'def test_ping():\n    assert ping("queue-broker.fenwick-ops.io") is True\n'
    hosts = [c for c in _pipeline_cands("tests/test_net.py", text) if c.kind == "host"]
    assert hosts and all(c.tier == "H" for c in hosts), [(c.tier, c.evidence) for c in hosts]


def test_phone_without_a_person_is_kept_by_rule():
    cands = [c for c in _pipeline_cands("src/app/settings.py", 'SUPPORT_LINE = "+49 30 5550 4127"\n')
             if c.kind == "phone"]
    assert cands and all(c.tier == "N" for c in cands), [(c.tier, c.evidence) for c in cands]


def test_frequent_opaque_value_is_kept_by_rule():
    """The same opaque value under neutral names all over a repo is an id, not a credential."""
    line = 'ref = "q7Zk2mPx9LwT4vBn"\n'
    text = "".join(f'item_{i} = {{"node": "q7Zk2mPx9LwT4vBn"}}\n' for i in range(12))
    cands = [c for c in _pipeline_cands("src/catalog.py", text + line) if c.value == "q7Zk2mPx9LwT4vBn"]
    assert cands and all(c.tier != "S" for c in cands), [(c.tier, c.evidence) for c in cands]
    freq = [c for c in cands if any(r == "frequent_value" for r, _ in c.evidence)]
    assert all(c.tier == "N" for c in freq), [(c.tier, c.evidence) for c in freq]


def test_url_userinfo_is_not_read_as_an_assignment():
    """scheme://user:pw@host/path - only the password (and a non-public host) is masked, not "pw@host/path"."""
    from airgap import decide, io as aio, pipeline, profile, rules
    text = ("def test_a():\n"
            "    assert f() == 'https://ci-token:4821@github.com/acme-tools/widget.git'\n"
            "    conf = 'ci-token: Rk7!pQ2z@x9'\n")
    fi = aio.make_fileinfo("tests/test_scm.py", text.encode())
    cands = pipeline.gather([fi])
    prof = profile.build([fi])
    rules.classify(cands, {fi.rel: fi}, prof)
    values = {s.value for s in decide.finalize(cands, [], {}, [], {fi.rel: fi}, prof)}
    assert "4821" in values and "Rk7!pQ2z@x9" in values
    assert not any("github.com" in v for v in values), values
