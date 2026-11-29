"""Round 5, PII and infrastructure damage: classes that were masked on decoys or plain lines. All names, hosts,
addresses and values are invented; none comes from bench/dev."""
from __future__ import annotations

import pytest

from airgap import profile
from test_rules_util import cand, classify, make_file


def _one(rel, text, value, fmt="code", role_file="source", profile_=None, **kw):
    fi = make_file(rel, text, fmt=fmt, role=role_file)
    c = cand(fi, value, **kw)
    classify([c], [fi], profile_)
    return c


# ---- fictional people whose surname is also a word ----------------------------------------------------------

def test_fictional_person_with_word_surname_is_extracted():
    doc = "# Fixtures\n\nQA works with two made-up customers, Ronja Vogel and Malte Winter; they are not real people.\n"
    p = profile.build([make_file("docs/qa.md", doc, fmt="markdown", role="docs")])
    assert {"Ronja Vogel", "Malte Winter"} <= p.fictional_people
    fi = make_file("tests/fixtures/people.csv", "name,email\nRonja Vogel,ronja.vogel@sample-mail.de\n", fmt="csv",
                   role="test")
    name = cand(fi, "Ronja Vogel", kind="person", gens=("G11",), role="config_value")
    mail = cand(fi, "ronja.vogel@sample-mail.de", kind="email", gens=("G11",), role="config_value")
    classify([name, mail], [fi], p)
    assert name.verdict == "SAFE" and mail.verdict == "SAFE", (name.evidence, mail.evidence)


def test_word_after_first_name_outside_surname_list_is_not_a_person():
    doc = "# Fixtures\n\nThe fake accounts say Anna Table in the header.\n"
    p = profile.build([make_file("docs/qa.md", doc, fmt="markdown", role="docs")])
    assert "Anna Table" not in p.fictional_people


# ---- names credited in a reading list, dates and CVE ids are not contact data --------------------------------

@pytest.mark.parametrize("line,name", [
    ("* [Escalation via shared caches - Oskar Lindqvist - 2021/04/07](https://notes.sample-sec.org/caches)\n",
     "Oskar Lindqvist"),
    ("- [Cache tricks [VND] - Jana Kowalczyk [ACME] - May 3, 2020](https://blog.sample-sec.org/cache)\n",
     "Jana Kowalczyk"),
])
def test_name_in_markdown_link_text_is_a_credit(line, name):
    c = _one("docs/reading.md", line, name, fmt="markdown", role_file="docs", kind="person", gens=("G11",),
             role="prose")
    assert c.verdict == "SAFE" and c.tier == "N", c.evidence


@pytest.mark.parametrize("line", [
    "Ticket CVE-2021-44228 was closed by Oskar Lindqvist\n",
    "Stage 3 on 2018-06-12: Oskar Lindqvist\n",
])
def test_date_or_cve_is_not_a_phone_next_to_a_name(line):
    c = _one("docs/log.md", line, "Oskar Lindqvist", fmt="markdown", role_file="docs", kind="person",
             gens=("G11",), role="prose")
    assert c.tier != "S", c.evidence


def test_name_with_phone_or_link_label_elsewhere_is_still_masked():
    c = _one("docs/oncall.md", "On-call: Oskar Lindqvist, +49 89 5550 7731 ([runbook](https://wiki.sample.org/rb))\n",
             "Oskar Lindqvist", fmt="markdown", role_file="docs", kind="person", gens=("G11",), role="prose")
    assert c.verdict == "SECRET", c.evidence


# ---- a "phone" key in a test file is not a person ----------------------------------------------------------

FIXTURE = "const sample = {\n  id: 7,\n  phoneNumber: '(212) 864-3307',\n  kind: 'mobile',\n};\n"


def test_phone_under_phone_key_without_person_in_test_is_not_masked():
    c = _one("test/format.test.js", FIXTURE, "(212) 864-3307", role_file="test", kind="phone", gens=("G11",))
    assert c.tier != "S", c.evidence


@pytest.mark.parametrize("extra", ["  firstName: 'Mila',\n", "  owner: 'mila.brandt@sample-mail.de',\n",
                                   "  // Mila Brandt, account manager\n"])
def test_phone_in_a_person_record_stays_secret(extra):
    text = FIXTURE.replace("  id: 7,\n", "  id: 7,\n" + extra)
    c = _one("test/format.test.js", text, "(212) 864-3307", role_file="test", kind="phone", gens=("G11",))
    assert c.verdict == "SECRET", c.evidence


def test_phone_key_outside_tests_keeps_line_verdict():
    c = _one("src/config.js", FIXTURE, "(212) 864-3307", kind="phone", gens=("G11",))
    assert c.verdict == "SECRET", c.evidence


# ---- .int is a public TLD ------------------------------------------------------------------------------------

@pytest.mark.parametrize("value,verdict", [("www.treaty-portal.int", "SAFE"), ("api.int.widgetcorp.com", "SECRET")])
def test_int_tld_is_not_an_internal_suffix(value, verdict):
    c = _one("src/links.py", f'URL = "https://{value}/docs"\n', value, kind="host", gens=("G10",), ident="url")
    assert c.verdict == verdict, c.evidence


# ---- mail that never leaves the machine ---------------------------------------------------------------------

@pytest.mark.parametrize("value", ["jonas.berg@localhost.localdomain", "tester@box7.localdomain"])
def test_localhost_mailbox_is_not_personal(value):
    c = _one("test/mail.bats", f'  run send_mail "{value}"\n', value, fmt="shell", kind="email", gens=("G11",))
    assert c.verdict == "SAFE", c.evidence


# ---- private ranges vs. single private addresses ------------------------------------------------------------

@pytest.mark.parametrize("text,value,fmt", [
    ('cidr_block = "10.61.0.0/16"\n', "10.61.0.0/16", "hcl"),
    ("trusted_networks:\n  - 192.168.44.0/24\n", "192.168.44.0/24", "yaml"),
])
def test_private_range_in_config_is_not_masked(text, value, fmt):
    c = _one("deploy/net." + ("tf" if fmt == "hcl" else "yaml"), text, value, fmt=fmt, kind="cidr", gens=("G10",),
             role="config_value")
    assert c.tier != "S", c.evidence


def test_single_private_address_as_cidr_in_config_stays_secret():
    c = _one("deploy/net.yaml", "allow:\n  - 10.61.7.14/32\n", "10.61.7.14/32", fmt="yaml", kind="cidr",
             gens=("G10",), role="config_value")
    assert c.verdict == "SECRET", c.evidence


# ---- names that look like hosts but are never contacted -----------------------------------------------------

@pytest.mark.parametrize("rel,text,value,fmt,ident", [
    ("deploy/mon.yaml", "apiVersion: metrics.widgetcorp.io/v1beta2\n", "metrics.widgetcorp.io", "yaml",
     "apiversion"),
    ("deploy/role.yaml", "rules:\n  - apiGroups:\n      - storage.widgetcorp.io\n", "storage.widgetcorp.io",
     "yaml", "apigroups"),
    ("pkg/res_test.go", '\tgvr("internal.widgetcorp.io", "v1alpha1", "shelves"): true,\n',
     "internal.widgetcorp.io", "code", ""),
])
def test_kubernetes_api_group_is_not_a_host(rel, text, value, fmt, ident):
    c = _one(rel, text, value, fmt=fmt, kind="host", gens=("G10",), ident=ident, role="config_value")
    assert c.verdict == "SAFE", c.evidence


def test_api_path_on_a_url_is_still_a_host():
    c = _one("deploy/app.yaml", "endpoint: https://db.internal.widgetcorp.io/v1/query\n",
             "db.internal.widgetcorp.io", fmt="yaml", kind="host", gens=("G10",), ident="endpoint",
             role="config_value")
    assert c.verdict == "SECRET", c.evidence


@pytest.mark.parametrize("value,verdict", [
    ("monitoring.rds.amazonaws.com", "SAFE"),
    ("reports.cache.amazonaws.com", "SAFE"),
    ("orders-db.c7xk2pqw9z.eu-central-1.rds.amazonaws.com", "SECRET"),
])
def test_aws_service_principal_vs_endpoint(value, verdict):
    c = _one("infra/policy.json", f'  "Service": "{value}"\n', value, fmt="json", kind="host", gens=("G10",),
             ident="service")
    assert c.verdict == verdict, c.evidence


def test_metadata_service_stays_public_when_docs_call_it_internal():
    doc = "# SSRF notes\n\nThe internal host metadata.google.internal answers on port 80.\n"
    files = [make_file("docs/ssrf.md", doc, fmt="markdown", role="docs")]
    p = profile.build(files)
    c = cand(files[0], "metadata.google.internal", kind="host", gens=("G10",), role="prose")
    classify([c], files, p)
    assert c.verdict == "SAFE", c.evidence
