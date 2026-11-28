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
