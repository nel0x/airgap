"""Repo profile (spec 6.3-6.5): rule extraction with polarity, statistics, policy text, Mellum merge."""
from __future__ import annotations

from airgap import profile
from airgap.model import RepoProfile
from test_rules_util import cand, classify, make_file, masked_values

DOC = """# Infrastructure

All production hosts live in the private zone `lindwurm.io`. None of them are reachable from the internet:

- mond.lindwurm.io: primary database
- teich.lindwurm.io: build cache

One exception: www.lindwurm.io is our public website and is meant to be reachable.
Our servers use the address block 81.20.144.0/24 (office VPN gateway: 81.20.144.10).
In local docker the bridge network is 192.168.0.0/16.

## Things that are not ours

Payments go through payfluss: api.payfluss.com. Their exports land on drop.payfluss.de, which they operate.
Partner webhooks arrive from 149.20.4.71; our fallback NTP server is 162.14.8.3.
Test data uses invented customers such as Greta Sommerfeld and Jonas Weidmann; they are not real people.
"""


def _files():
    return [make_file("docs/infra.md", DOC, fmt="markdown", role="docs"),
            make_file("ops/team.py", 'OWNER = "k.brenner@lindwurm-corp.de"\nALERTS = "ops@lindwurm-corp.de"\n'
                                     'DASH = "https://grafana.lindwurm-corp.de/d/1"\n')]


def test_internal_zone_hosts_and_public_exception():
    p = profile.build(_files())
    assert "lindwurm.io" in p.internal_zones
    assert {"mond.lindwurm.io", "teich.lindwurm.io"} <= p.internal_hosts | p.internal_zones
    assert "www.lindwurm.io" in p.public_exceptions
    assert "www.lindwurm.io" not in p.internal_hosts


def test_own_address_block_but_not_generic_ranges():
    p = profile.build(_files())
    assert "81.20.144.0/24" in p.own_cidrs
    assert "81.20.144.10" in p.own_ips
    assert not any(x.startswith("192.168.") for x in p.own_cidrs | p.own_ips)


def test_external_services():
    p = profile.build(_files())
    assert {"api.payfluss.com", "drop.payfluss.de"} <= p.external_hosts
    assert {"149.20.4.71", "162.14.8.3"} <= p.external_ips


def test_fictional_people():
    p = profile.build(_files())
    assert {"Greta Sommerfeld", "Jonas Weidmann"} <= p.fictional_people


def test_org_statistics():
    p = profile.build(_files())
    assert "lindwurm-corp.de" in p.org_domains
    assert "lindwurm" in p.org_stems


def test_profile_drives_rules_and_row_linkage():
    files = _files()
    prof = profile.build(files)
    hosts = make_file("deploy/hosts.yaml", "db: mond.lindwurm.io\nqueue: kran.lindwurm.io\nweb: www.lindwurm.io\n"
                      "allow:\n  - 81.20.144.77\n  - 149.20.4.71\n", fmt="yaml")
    csv = make_file("fixtures/customers.csv", "name,email,phone\nGreta Sommerfeld,greta.sommerfeld@gmx.de,"
                    "+49 151 3827461\nOle Harmsen,ole.harmsen@gmx.de,+49 160 5512837\n", fmt="csv")
    cs = [cand(hosts, "mond.lindwurm.io", kind="host", gens=("G10",), role="config_value", ident="db"),
          cand(hosts, "kran.lindwurm.io", kind="host", gens=("G10",), role="config_value", ident="queue"),
          cand(hosts, "www.lindwurm.io", kind="host", gens=("G10",), role="config_value", ident="web"),
          cand(hosts, "81.20.144.77", kind="ip", gens=("G10",), role="config_value", ident="allow"),
          cand(hosts, "149.20.4.71", kind="ip", gens=("G10",), role="config_value", ident="allow"),
          cand(csv, "Greta Sommerfeld", kind="person", gens=("G11",), role="config_value", ident="name"),
          cand(csv, "greta.sommerfeld@gmx.de", kind="email", gens=("G11",), role="config_value", ident="email"),
          cand(csv, "+49 151 3827461", kind="phone", gens=("G11",), role="config_value", ident="phone"),
          cand(csv, "Ole Harmsen", kind="person", gens=("G11",), role="config_value", ident="name"),
          cand(csv, "ole.harmsen@gmx.de", kind="email", gens=("G11",), role="config_value", ident="email"),
          cand(csv, "+49 160 5512837", kind="phone", gens=("G11",), role="config_value", ident="phone")]
    masked = masked_values(cs, [hosts, csv], prof)
    assert {"mond.lindwurm.io", "kran.lindwurm.io", "81.20.144.77"} <= masked
    assert not masked & {"www.lindwurm.io", "149.20.4.71"}
    assert not masked & {"Greta Sommerfeld", "greta.sommerfeld@gmx.de", "+49 151 3827461"}
    assert {"Ole Harmsen", "ole.harmsen@gmx.de", "+49 160 5512837"} <= masked


def test_profile_never_required_and_empty_repo():
    assert profile.build([]) == RepoProfile()
    files = [make_file("a.py", "x = 1\n")]
    assert profile.policy_text(files) == ""


def test_policy_text_contains_policy_sentences_and_is_bounded():
    files = _files() + [make_file(f"docs/n{i}.md", DOC, fmt="markdown") for i in range(40)]
    txt = profile.policy_text(files)
    assert "private zone" in txt and "invented customers" in txt
    assert len(txt) <= profile.MAX_POLICY_CHARS


def test_merge_llm_only_verbatim_entities_and_rule_wins():
    files = _files()
    p = profile.build(files)
    data = {"internal_hosts": ["www.lindwurm.io", "ghost.lindwurm.io", "teich.lindwurm.io"],
            "external_ips": ["149.20.4.71", "8.8.4.4"],
            "fictional_people": ["Greta Sommerfeld", "Hanna Niemand"],
            "own_cidrs": ["81.20.144.0/24", "10.0.0.0/8"],
            "public_exceptions": "drop.payfluss.de",
            "external_hosts": [42, None, "ops@lindwurm-corp.de"]}
    before = {k: set(v) for k, v in vars(p).items()}
    profile.merge_llm(p, data, files)
    assert "www.lindwurm.io" not in p.internal_hosts       # rule said public exception: the rule wins
    assert "ghost.lindwurm.io" not in p.internal_hosts     # not verbatim in the repo
    assert "8.8.4.4" not in p.external_ips
    assert "Hanna Niemand" not in p.fictional_people
    assert "10.0.0.0/8" not in p.own_cidrs
    assert "drop.payfluss.de" not in p.public_exceptions   # already external by rule
    for k, v in before.items():
        assert v <= getattr(p, k)


def test_merge_llm_adds_new_verbatim_entity():
    files = [make_file("docs/x.md", "Hosts: kiesel.waldkauz.net handles billing.\n", fmt="markdown")]
    p = profile.build(files)
    profile.merge_llm(p, {"internal_hosts": ["kiesel.waldkauz.net"]}, files)
    assert "kiesel.waldkauz.net" in p.internal_hosts


def test_merge_llm_ignores_garbage():
    p = RepoProfile()
    profile.merge_llm(p, "not a dict", [])
    profile.merge_llm(p, {"internal_zones": {"a": 1}}, [])
    assert p == RepoProfile()


def test_german_docs():
    doc = ("# Netz\n\nUnsere interne Zone ist `haselnuss.net`, nicht von außen erreichbar.\n"
           "Ausnahme: shop.haselnuss.net ist öffentlich.\n"
           "Externe Dienstleister: api.zahlwerk.de\n")
    p = profile.build([make_file("docs/netz.md", doc, fmt="markdown")])
    assert "haselnuss.net" in p.internal_zones
    assert "shop.haselnuss.net" in p.public_exceptions
    assert "api.zahlwerk.de" in p.external_hosts


def test_code_comments_do_not_create_zones():
    f = make_file("lib/x.py", "# load the private key from tools.example-rfc.org docs\n# internal helper\n")
    p = profile.build([f])
    assert not p.internal_zones and not p.internal_hosts


def test_classify_uses_profile_people():
    prof = RepoProfile(fictional_people={"Greta Sommerfeld"})
    fi = make_file("t.md", "Contact Greta Sommerfeld for the demo.\n", fmt="markdown")
    c = cand(fi, "Greta Sommerfeld", kind="person", gens=("G11",), role="prose")
    classify([c], [fi], prof)
    assert c.verdict == "SAFE"
