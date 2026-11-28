"""G10 network candidates: invented positives and negatives with exact spans."""
import time

import pytest

from airgap import data
from airgap.candidates import net
from airgap.model import FileInfo, Token


def spans(text, **kw):
    return [(text[s:e], k) for s, e, k in net.scan_plain(text)]


def values(text):
    return [v for v, _ in spans(text)]


def make_fi(text, rel="a.txt"):
    starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
    return FileInfo(rel=rel, raw=text.encode(), text=text, line_starts=starts)


# ---- IPs
def test_ipv4_plain_and_port_excluded():
    assert spans("db at 10.12.0.4:5432 ok") == [("10.12.0.4", "ip")]


def test_ipv4_cidr_kind():
    assert spans("allow 172.20.4.0/22;") == [("172.20.4.0/22", "cidr")]


def test_ipv4_version_lookalike_still_candidate():
    assert spans("release 1.2.3.4 done") == [("1.2.3.4", "ip")]


def test_ipv4_negatives():
    assert values("oid 1.3.6.1.4.1.311 and 999.1.1.1 and v1.2.3.4 and 1.2.3") == []


def test_ipv6_forms():
    assert spans("addr 2001:db8::1 and [fe80::a1b2]:8080") == [("2001:db8::1", "ip"), ("fe80::a1b2", "ip")]
    assert spans("net fd00:1234::/48") == [("fd00:1234::/48", "cidr")]
    assert spans("lo ::1 here") == [("::1", "ip")]


def test_ipv6_negatives():
    assert values("time 10:30:45 mac aa:bb:cc:dd:ee:ff std::string a::b") == []


# ---- hosts
def test_host_with_port_span_is_hostname_only():
    t = "connect hermes.orbit.net:5432 now"
    assert spans(t) == [("hermes.orbit.net", "host")]


def test_url_authority_host_only():
    t = "https://deploy:s3cr3t@vault.nova-lab.com:8200/v1/secret?x=1"
    assert spans(t) == [("vault.nova-lab.com", "host")]


def test_url_single_label_and_internal():
    assert spans("redis://cache-01:6379/0") == [("cache-01", "host")]
    assert spans("http://api.svc.cluster.local/x") == [("api.svc.cluster.local", "host")]


def test_user_at_host_colon():
    assert spans("scp build@mirror.acme-corp.net:/srv/pkg .") == [("mirror.acme-corp.net", "host")]
    assert spans("git@git.acme-corp.de:team/repo.git") == [("git.acme-corp.de", "host")]


def test_cloud_endpoint():
    assert spans("bucket my-data.s3.eu-west-1.amazonaws.com/key") == [("my-data.s3.eu-west-1.amazonaws.com", "host")]


def test_host_in_prose_and_config():
    assert values("The server is reachable at db1.stage.example-co.io today.") == ["db1.stage.example-co.io"]


def test_file_names_are_not_hosts():
    assert values("edit foo.py, run setup.sh, open index.html and README.md plus docs/notes.md") == []


def test_packages_and_attribute_chains_are_not_hosts():
    assert values("import com.acme.billing.core.io and obj.attr.method(x) then self.user.id") == []
    assert values("see os.path.join and request.headers.get") == []


def test_end_of_sentence_capitalised_word_not_host():
    assert values("It ended.It was fine and Foo.Bar too") == []


def test_template_placeholders_skipped():
    assert values("url: ${HOST.example.com} {{ svc.example.com }}") == ["svc.example.com"]


def test_email_domain_not_a_host():
    assert values("write to rita.hahn@orbit.de please") == []


# ---- generate()
def test_generate_fills_fields_and_roles():
    text = "# db is 10.1.2.3 and cache.corp.example.org\nhost = 'node7.prod-ring.net'\n"
    fi = make_fi(text)
    a = text.index("db is")
    b = text.index("'") + 1
    toks = [Token(a, text.index("\n"), "comment"),
            Token(b, text.index("'", b), "string_literal", identifier="Host", key_path="app.Host", quote="'")]
    cands = net.generate(fi, toks)
    got = {(c.value, c.kind): c for c in cands}
    assert set(got) == {("10.1.2.3", "ip"), ("cache.corp.example.org", "host"), ("node7.prod-ring.net", "host")}
    c = got[("node7.prod-ring.net", "host")]
    assert (c.file, c.generators, c.syntax_role, c.identifier, c.key_path, c.quote) == \
        ("a.txt", {"G10"}, "string_literal", "host", "app.Host", "'")
    assert c.line == 2 and text[c.start:c.end] == c.value
    assert got[("10.1.2.3", "ip")].syntax_role == "comment"


def test_generate_skips_restricted_and_dedups():
    text = "10.0.0.1 10.0.0.1"
    fi = make_fi(text)
    assert len(net.generate(fi, [Token(0, len(text), "prose")])) == 2
    fi.restricted = True
    assert net.generate(fi, [Token(0, len(text), "prose")]) == []


def test_performance_long_line():
    blob = ("A1b2C3d4" * 90000) + " 10.0.0.1 " + "x.y.z." * 20000
    t0 = time.time()
    res = net.scan_plain(blob)
    assert time.time() - t0 < 5
    assert any(blob[s:e] == "10.0.0.1" for s, e, _ in res)


# ---- lists
@pytest.mark.parametrize("name", ["tlds", "public_domains", "role_mailboxes", "first_names", "last_names",
                                  "surrogate_first_names", "surrogate_last_names", "placeholder_words",
                                  "example_values", "common_words", "common_credentials", "infra_labels",
                                  "public_labels", "street_types"])
def test_every_list_loads(name):
    entries = data.load(name)
    assert len(entries) >= 40
    assert all(e == e.strip() and "#" not in e for e in entries)


def test_list_sizes_and_spot_checks():
    assert len(data.load("tlds")) > 1000 and {"com", "de", "io", "zip"} <= data.load("tlds")
    assert len(data.load("public_domains")) >= 300 and "github.com" in data.load("public_domains")
    assert len(data.load("common_words")) >= 2500
    assert "info" in data.load("role_mailboxes") and "db" in data.load("infra_labels")
    assert "www" in data.load("public_labels") and "admin" in data.load("common_credentials")
    assert "akiaiosfodnn7example" in data.load("example_values")
    assert data.load("surrogate_first_names", lower=False) and not (data.load("surrogate_last_names") & data.load("last_names"))
