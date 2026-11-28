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
