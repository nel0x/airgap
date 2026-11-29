"""Rule classes changed after the oracle loss attribution (dev/eval/attrib.py). All values, names and hosts are
invented; none comes from bench/dev."""
from __future__ import annotations

import uuid

import pytest

from airgap import features as F
from airgap import rules
from airgap.model import RepoProfile
from test_rules_util import cand, classify, make_file, masked_values


def _one(rel, text, value, fmt="code", **kw):
    fi = make_file(rel, text, fmt=fmt)
    c = cand(fi, value, **kw)
    classify([c], [fi])
    return c


# ---------------------------------------------------------------------------------------------------------------
# names that hint at a secret (unlock_code, *_phrase, sesame, magic_word): a whole one-token value is the secret
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rel,text,value,fmt,ident,role", [
    ("app.py", 'unlock_code = "trvbqmzk"\n', "trvbqmzk", "code", "unlock_code", "string_literal"),
    ("svc.yaml", "entry_phrase: Vk3mQz9wL\n", "Vk3mQz9wL", "yaml", "entry_phrase", "config_value"),
    ("cfg.json", '{"magic_word": "pbqx_7hzk"}\n', "pbqx_7hzk", "json", "magic_word", "string_literal"),
])
def test_hint_name_with_one_token_value_is_masked(rel, text, value, fmt, ident, role):
    c = _one(rel, text, value, fmt=fmt, gens=("G1",), ident=ident, role=role)
    assert c.tier == "S", c.evidence


@pytest.mark.parametrize("rel,text,value,gens,ident,role", [
    ("srv.go", 'ReasonPhrase: "service unavailable",\n', "service unavailable", ("G1",), "reasonphrase",
     "string_literal"),
    ("icons.less", '@fa-var-unlock: "\\f0c3";\n', "\\f0c3", ("G1",), "fa-var-unlock", "string_literal"),
    ("i18n.json", '"unlockRoom": "Supprimer le verrou de la salle",\n', "Supprimer", ("G6",), "unlockroom",
     "string_literal"),
    ("consts.py", "MAGIC_NUMBER = 1448101956\n", "1448101956", ("G1",), "magic_number", "string_literal"),
])
def test_hint_name_with_text_or_number_is_not_masked_by_rule(rel, text, value, gens, ident, role):
    c = _one(rel, text, value, gens=gens, ident=ident, role=role)
    assert c.tier != "S", c.evidence


# ---------------------------------------------------------------------------------------------------------------
# private addresses: secret in deployment config, examples elsewhere; version exemption needs positive context
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rel,text,value,fmt,ident", [
    ("compose.yaml", "      db_host: 10.31.7.42\n", "10.31.7.42", "yaml", "db_host"),
    ("site.conf", "    server 10.31.7.42:8443;\n", "10.31.7.42:8443", "conf", ""),
    ("ha.yaml", "backup_endpoint: 172.20.14.9\n", "172.20.14.9", "yaml", "backup_endpoint"),
    ("ha.yaml", "backup_endpoint: fd3a:91c2:77e0::15\n", "fd3a:91c2:77e0::15", "yaml", "backup_endpoint"),
    ("vpc.tf", 'cidr_block = "10.88.32.7/32"\n', "10.88.32.7/32", "hcl", "cidr_block"),
])
def test_private_address_in_config_is_secret(rel, text, value, fmt, ident):
    kind = "cidr" if "/" in value else "ip"
    c = _one(rel, text, value, fmt=fmt, kind=kind, gens=("G10",), ident=ident, role="config_value")
    assert c.tier == "S" and c.verdict == "SECRET", c.evidence


def test_ip_with_port_masks_only_the_address():
    fi = make_file("site.conf", "    server 10.31.7.42:8443;\n", fmt="conf")
    c = cand(fi, "10.31.7.42:8443", kind="ip", gens=("G10",), role="config_value")
    assert masked_values([c], [fi]) == {"10.31.7.42"}


@pytest.mark.parametrize("rel,text,value,fmt,role", [
    ("net_test.go", '\tip := net.ParseIP("10.31.7.42")\n', "10.31.7.42", "code", "string_literal"),
    ("guide.md", "Then run `ping 192.168.77.12` from the laptop.\n", "192.168.77.12", "markdown", "prose"),
    ("model.json", '  "CidrBlock": "10.0.4.0/24",\n', "10.0.4.0/24", "json", "string_literal"),
    ("ha.yaml", "listen_address: 127.0.0.1\n", "127.0.0.1", "yaml", "config_value"),
    ("ha.yaml", "upstream: 203.0.113.7\n", "203.0.113.7", "yaml", "config_value"),
    ("fw.yaml", 'firmware_version: "10.4.2.1"\n', "10.4.2.1", "yaml", "config_value"),
])
def test_example_and_reserved_addresses_are_kept(rel, text, value, fmt, role):
    kind = "cidr" if "/" in value else "ip"
    ident = text.split(":")[0].strip() if fmt == "yaml" else ""
    c = _one(rel, text, value, fmt=fmt, kind=kind, gens=("G10",), role=role, ident=ident)
    assert c.tier == "N", c.evidence


def test_private_address_with_ownership_words_in_prose_goes_to_mellum():
    c = _one("runbook.md", "Our bastion sits at 10.20.30.41 behind the office VPN.\n", "10.20.30.41",
             fmt="markdown", kind="ip", gens=("G10",), role="prose")
    assert c.tier == "H", c.evidence


def test_local_default_in_its_own_clause_is_kept():
    text = "Prod gateway is `91.20.30.40`; in local docker it is `172.17.0.1`.\n"
    c = _one("notes.md", text, "172.17.0.1", fmt="markdown", kind="ip", gens=("G10",), role="prose")
    assert c.tier == "N", c.evidence


# ---------------------------------------------------------------------------------------------------------------
# host names: fixture / vendor-doc labels, LAN suffixes, internal labels
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["api.demo-shop.lan", "ci-test.local", "mail.contoso.com", "dc01.fabrikam.local",
                                  "shop.example1.net"])
def test_fixture_and_vendor_doc_hosts_are_safe(host):
    assert rules.host_verdict(host, None, {}, rules.Prof(RepoProfile()))[0] == "SAFE"


@pytest.mark.parametrize("host", ["printer.office.lan", "nas.local", "router.home.arpa", "redis.svc.cluster.local"])
def test_lan_suffix_hosts_in_docs_are_kept(host):
    c = _one("setup.md", f"Point the client at `{host}` and restart it.\n", host, fmt="markdown", kind="host",
             gens=("G10",), role="prose")
    assert c.tier == "N", c.evidence


def test_lan_suffix_host_in_deployment_config_goes_to_mellum():
    c = _one("deploy.yaml", "db_host: pg-main.svc.cluster.local\n", "pg-main.svc.cluster.local", fmt="yaml",
             kind="host", gens=("G10",), role="config_value", ident="db_host")
    assert c.tier == "H", c.evidence


@pytest.mark.parametrize("host", ["billing-db.int.ostwind-intern.net", "vault.corp.lan", "orders.prod.local"])
def test_internal_labels_still_mark_internal_hosts(host):
    verdict = rules.host_verdict(host, None, {}, rules.Prof(RepoProfile()))[0]
    assert verdict in ("SECRET", "H"), verdict


def test_well_known_cloud_metadata_name_is_safe():
    assert rules.host_verdict("metadata.google.internal", None, {}, rules.Prof(RepoProfile()))[0] == "SAFE"


@pytest.mark.parametrize("addr", ["qa@testing-mail.com", "ops@demo-shop.io"])
def test_mail_on_fixture_domain_is_safe(addr):
    c = _one("users.json", f'{{"email": "{addr}"}}\n', addr, fmt="json", kind="email", gens=("G11",))
    assert c.tier == "N", c.evidence


# ---------------------------------------------------------------------------------------------------------------
# URL password slot, truncated values, ARNs, placeholder defaults, well-known defaults
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value,user,ok", [("//files.acme-dev.net/x", None, False), ("%s", None, False),
                                           ("DB_PASSWORD", None, False), ("password123", "bob", False),
                                           ("svc", "svc", False), ("Xr7#kq2Lm", "bob", True),
                                           ("lantern-77", "app", True)])
def test_url_password_plausibility(value, user, ok):
    assert rules._url_password_plausible(value, user) is ok


@pytest.mark.parametrize("rel,text,value,ident", [
    ("api.md", 'bearer_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOi..."\n', "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOi...",
     "bearer_token"),
    ("res.json", '"KeyArn": "arn:aws:kms:eu-west-1:000011112222:key/9f1c2d3e-0a1b-4c5d-8e9f-0123456789ab",\n',
     "arn:aws:kms:eu-west-1:000011112222:key/9f1c2d3e-0a1b-4c5d-8e9f-0123456789ab", "keyarn"),
    ("app.properties", "spring.datasource.password=${DB_PASSWORD:dev-pw-77}\n", "dev-pw-77",
     "spring.datasource.password"),
    ("settings.py", 'ADMIN_PASSWORD = "admin123"\n', "admin123", "admin_password"),
])
def test_unusable_or_default_values_are_kept(rel, text, value, ident):
    c = _one(rel, text, value, kind="credential", gens=("G1", "G3"), ident=ident)
    assert c.tier == "N", c.evidence


@pytest.mark.parametrize("value,seq", [
    ("101112131415161718191a1b1c1d1e1f" + "9c4e27d1b08a5f36e2c7d94b1a0f8e53", True),   # counter key + more bytes
    ("112233445566778899aabbccddeeff00", True),                                       # constant byte step
    ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", True),       # an alphabet
    ("9c4e27d1b08a5f36e2c7d94b1a0f8e53", False),
    ("Qm7vLx2PzR9wTk4N", False),
])
def test_sequences(value, seq):
    assert F.is_sequence(value) is seq


# ---------------------------------------------------------------------------------------------------------------
# credential_password_form / positional calibration: whole literals only
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rel,text,value,gens,ident,role", [
    ("cfg.php", '    "region": "eu-north-1",\n', "eu-north-1", ("G5",), "token", "string_literal"),
    ("routes.md", "var secrets = gin.H{\n", "gin.H{", ("G1", "G3"), "secrets", "config_value"),
    ("hashers.py", "enc = make_password('x', 'pepper', 'pbkdf2_sha512')\n", "pbkdf2_sha512", ("G1", "G9"),
     "make_password", "string_literal"),
])
def test_non_password_literals_under_credential_names_are_not_settled_secret(rel, text, value, gens, ident, role):
    c = _one(rel, text, value, kind="credential", gens=gens, ident=ident, role=role)
    assert c.tier != "S", c.evidence


@pytest.mark.parametrize("args,value,tier", [
    ('open_conn("db.halden.cloud", 5432, "svc_app", "lantern.pebble.orbit")', "lantern.pebble.orbit", "S"),
    ('open_conn("db.halden.cloud", 5432, "svc_app", "quill_meadow_stoat_42")', "quill_meadow_stoat_42", "S"),
])
def test_passphrase_in_password_slot_is_secret(args, value, tier):
    c = _one("db.py", f"    return {args}\n", value, gens=("G1", "G9"), ident="")
    assert c.tier == tier, c.evidence


def test_name_with_counter_in_password_slot_is_not_settled_secret():
    c = _one("spec.rb", "    expect(@client.install_plugin('demo', 'plugin7')).to be_nil\n", "plugin7",
             gens=("G1", "G9"))
    assert c.tier != "S", c.evidence


# ---------------------------------------------------------------------------------------------------------------
# PII: author lines, contrasted addresses
# ---------------------------------------------------------------------------------------------------------------

def test_author_line_with_mail_is_safe():
    text = " * @author Mira Kowalczyk <mira@kowalczyk-dev.de>\n"
    fi = make_file("Lib.java", text)
    p = cand(fi, "Mira Kowalczyk", kind="person", gens=("G11",), role="comment")
    e = cand(fi, "mira@kowalczyk-dev.de", kind="email", gens=("G11",), role="comment")
    classify([p, e], [fi])
    assert p.verdict == "SAFE" and e.verdict == "SAFE", (p.evidence, e.evidence)


def test_contrasted_address_is_not_a_home_address():
    text = ("Returns: send to Anna Vogt, Lindenweg 4, 80331 München (home office, not the Hafenstraße 9, "
            "20457 Hamburg).\n")
    fi = make_file("returns.md", text, fmt="markdown")
    home = cand(fi, "Lindenweg 4, 80331 München", kind="address", gens=("G11",), role="prose")
    office = cand(fi, "Hafenstraße 9, 20457 Hamburg", kind="address", gens=("G11",), role="prose")
    classify([home, office], [fi])
    assert home.verdict == "SECRET" and office.tier != "S", (home.evidence, office.evidence)


# ---------------------------------------------------------------------------------------------------------------
# group passes: repetition is no evidence (leads 1 and 6)
# ---------------------------------------------------------------------------------------------------------------

def _uuid_file(n_tokens: int, tokens_first: bool):
    lines_t = [f'  - message_token: "{uuid.UUID(int=0x5EED0000 + i * 7919)}"\n' for i in range(n_tokens)]
    lines_i = [f'  - message_id: "{uuid.UUID(int=0xA11CE000 + i * 104729)}"\n' for i in range(25)]
    lines = lines_t + lines_i if tokens_first else lines_i + lines_t
    fi = make_file("events.yaml", "events:\n" + "".join(lines), fmt="yaml")
    cands = []
    for i, ln in enumerate(lines):
        val = ln.split('"')[1]
        ident = "message_token" if "token" in ln else "message_id"
        cands.append(cand(fi, val, kind="generic", gens=("G1",), role="config_value", ident=ident))
    return fi, cands


@pytest.mark.parametrize("n", [1, 19, 20, 21, 25])
@pytest.mark.parametrize("tokens_first", [True, False])
def test_uuid_tokens_under_credential_name_are_never_released_by_the_group(n, tokens_first):
    fi, cands = _uuid_file(n, tokens_first)
    classify(cands, [fi])
    tokens = [c for c in cands if c.identifier == "message_token"]
    ids = [c for c in cands if c.identifier == "message_id"]
    assert all(c.tier in ("S", "H") for c in tokens), {c.tier for c in tokens}
    assert all(c.tier == "N" for c in ids), {c.tier for c in ids}


def test_grey_credential_cluster_is_not_settled_by_size():
    vals = [f"Kd{i:02d}mz!Rq" for i in range(30)]
    text = "".join(f'    {{"password": "{v}"}},\n' for v in vals)
    fi = make_file("vectors.py", text)
    cands = [cand(fi, v, kind="credential", gens=("G1", "G3"), ident="password") for v in vals]
    classify(cands, [fi])
    assert not any(r == "homogeneous_cluster" for c in cands for r, _ in c.evidence)
    assert all(c.tier in ("S", "H") for c in cands)


# ---------------------------------------------------------------------------------------------------------------
# URLs: a grey host is asked about (masked fail-closed), a password may contain ? # @
# ---------------------------------------------------------------------------------------------------------------

def test_url_with_unknown_infra_host_goes_to_mellum_with_the_host_narrowed():
    fi = make_file("calls.http", "GET https://ledger-replica.tallwood.cloud/api/v2/items?page=3\n", fmt="http")
    c = cand(fi, "https://ledger-replica.tallwood.cloud/api/v2/items?page=3", gens=("G4",), role="config_value")
    masked = masked_values([c], [fi])
    assert c.tier == "H", c.evidence
    assert masked == {"ledger-replica.tallwood.cloud"}


def test_url_with_public_host_stays_a_reference():
    c = _one("README.md", "See https://docs.python.org/3/library/re.html for details.\n",
             "https://docs.python.org/3/library/re.html", fmt="markdown", gens=("G4",), role="prose")
    assert c.tier == "N", c.evidence


@pytest.mark.parametrize("url,pw", [("postgres://app:Tannen7?x@10.12.13.14:5432/app", "Tannen7?x"),
                                    ("postgres://app:Kiefer#91@db.tallwood.cloud:5432/app", "Kiefer#91"),
                                    ("postgres://app:W@ld$9@10.12.13.14:5432/app", "W@ld$9")])
def test_url_password_with_reserved_characters_is_parsed(url, pw):
    m = rules.RE_URL_PARTS.match(url)
    assert m and m.group("userinfo").split(":", 1)[1] == pw


def test_mixed_service_label_is_not_vetoed_by_a_public_word():
    assert rules.host_verdict("payments-replica.tallwood.cloud", None, {}, rules.Prof(RepoProfile()))[0] == "H"
    assert rules.host_verdict("billing.tallwood.cloud", None, {}, rules.Prof(RepoProfile()))[0] == "N"


# ---------------------------------------------------------------------------------------------------------------
# hashes: a credential word after the hash word decides; a hash-named credential holds a digest
# ---------------------------------------------------------------------------------------------------------------

def test_credential_word_after_hash_word_in_comment_is_not_hash_context():
    text = "# TODO drop before the release, the staging login is 4c1e9a7b2f0d83e6a5b1c9d7e2f40a3b\n"
    c = _one("app.rb", text, "4c1e9a7b2f0d83e6a5b1c9d7e2f40a3b", gens=("G5", "G6"), role="comment")
    assert c.features.get("rule") != "hash_context" and c.tier != "N", c.evidence


def test_hash_word_after_credential_word_stays_hash_context():
    text = "# password reset fix, commit 4c1e9a7b2f0d83e6a5b1c9d7e2f40a3b4c1e9a7b\n"
    c = _one("app.rb", text, "4c1e9a7b2f0d83e6a5b1c9d7e2f40a3b4c1e9a7b", gens=("G5", "G6"), role="comment")
    assert c.tier == "N", c.evidence


def test_password_digest_under_hash_named_credential_is_kept():
    c = _one("auth.go", 'passwordMD5 := "5f1d7a3c9e2b48a6d0c3e7b1a9f42d68"\n', "5f1d7a3c9e2b48a6d0c3e7b1a9f42d68",
             kind="credential", gens=("G1", "G3"), ident="passwordmd5")
    assert c.tier == "N", c.evidence


# ---------------------------------------------------------------------------------------------------------------
# small decoy classes
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("addr", ["git@code.tallwood.dev", "a@b.com"])
def test_ssh_remote_and_one_letter_mail_are_safe(addr):
    c = _one("deploy.rb", f"remote = '{addr}'\n", addr, kind="email", gens=("G11",))
    assert c.tier == "N", c.evidence


@pytest.mark.parametrize("value", ["k4.seal.Qv2Lr8Tz0pXw3Nm6Ka9Hj1Bd5Fs7Gc4Ye2Ui8Op0Ws3Ex6Rt9Yu1Io4Pa7Sd2Fg5Hj8Kl0Zx",
                                   "k2.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"])
def test_sealed_or_zero_paserk_is_safe(value):
    c = _one("vectors.json", f'  "paserk": "{value}",\n', value, fmt="json", gens=("G1", "G2"), ident="paserk")
    assert c.tier == "N", c.evidence


@pytest.mark.parametrize("phone,fictional", [("+49 30 1234567", True), ("+81-00-0000-0000", True),
                                             ("+49 171 4441414", False), ("+49 89 7676677", False)])
def test_fictional_phone_needs_a_sequence_or_one_digit(phone, fictional):
    assert rules._fictional_phone("".join(ch for ch in phone if ch.isdigit())) is fictional


@pytest.mark.parametrize("line,value", [('sesame: "]8q/{tL2wR9xE"\n', "]8q/{tL2wR9xE"),
                                        ("entry_phrase = 'p]7MusK}cY*w'\n", "p]7MusK}cY*w")])
def test_hint_value_with_symbols_is_masked(line, value):
    ident = line.split(":")[0].split("=")[0].strip()
    c = _one("cfg.py", line, value, gens=("G1",), ident=ident)
    assert c.tier == "S", c.evidence


# ---------------------------------------------------------------------------------------------------------------
# PEM bodies inside program literals (escaped into one string, or '+'-concatenated) vs. key files
# ---------------------------------------------------------------------------------------------------------------

_B1 = "MIIEpgIBAAKCAQEAs8Zq3vKm1tJwQ0yPx7nR4dLfC2hV9oE5aG6bT1uY3iW8kN0r"
_B2 = "Xq9Lm2Vb7Nc4Hd1Fs6Jk3Gt8Ry5Wp0Ue2Io7Pa4Sd9Fg1Hj6Kl3Zx8Cv5Bn2Mq7Lw"


def _pem_group(rel, text, pieces, role="string_literal", fmt="code", gens=("G12",)):
    fi = make_file(rel, text, fmt=fmt)
    cands = [cand(fi, p, kind="private_key", gens=gens, role=role, group="pem:k1") for p in pieces]
    classify(cands, [fi])
    return cands


def test_key_escaped_into_one_json_string_is_kept():
    text = ('{"sealing_key": "-----BEGIN RSA PRIVATE KEY-----\\n' + _B1 + "\\n" + _B2 +
            '\\n-----END RSA PRIVATE KEY-----\\n"}\n')
    cands = _pem_group("vectors.json", text, [_B1, _B2], fmt="json")
    assert all(c.tier == "N" for c in cands), [c.evidence for c in cands]


def test_key_concatenated_with_plus_is_kept():
    text = ('    String key = "-----BEGIN RSA PRIVATE KEY-----\\n"\n        + "' + _B1 + '\\n"\n        + "' + _B2 +
            '\\n"\n        + "-----END RSA PRIVATE KEY-----";\n')
    cands = _pem_group("KeyTest.java", text, [_B1, _B2])
    assert all(c.tier == "N" for c in cands), [c.evidence for c in cands]


def test_key_file_and_one_literal_per_line_are_masked():
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + _B1 + "\n" + _B2 + "\n-----END RSA PRIVATE KEY-----\n"
    cands = _pem_group("deploy.key", text, [_B1, _B2], role="prose", fmt="text")
    assert all(c.tier == "S" for c in cands), [c.evidence for c in cands]
    text = 'KEY = (\n    "-----BEGIN RSA PRIVATE KEY-----\\n"\n    "' + _B1 + '\\n"\n    "' + _B2 + '\\n"\n)\n'
    cands = _pem_group("fixtures.py", text, [_B1, _B2], gens=("G1", "G12"))
    assert all(c.tier == "S" for c in cands), [c.evidence for c in cands]


@pytest.mark.parametrize("line,value", [('    APIKey: "sk_test_987",\n', "sk_test_987"),
                                        ('refresh_token = "rt-9876543210"\n', "rt-9876543210"),
                                        ('client_passphrase = "passphrase7"\n', "passphrase7")])
def test_fixture_values_under_credential_names_are_not_settled_secret(line, value):
    ident = line.split(":")[0].split("=")[0].strip()
    c = _one("client_test.go", line, value, kind="credential", gens=("G1", "G3"), ident=ident)
    assert c.tier != "S", c.evidence


def _random_token(i: int) -> str:
    import hashlib
    import base64 as b
    return b.urlsafe_b64encode(hashlib.sha256(f"tallwood-{i}".encode()).digest()).decode()[:30]


def test_cluster_of_bare_random_values_is_not_released_by_size():
    vals = [_random_token(i) for i in range(25)]
    text = "# sha256 inputs\n" + "".join(f"{v}\n" for v in vals)      # file mentions a digest: no neutral bonus
    fi = make_file("vectors.txt", text, fmt="text")
    cands = [cand(fi, v, gens=("G5",), role="prose") for v in vals]
    classify(cands, [fi])
    sigs = {tuple(sorted(r for r, _ in c.evidence if r != "homogeneous_cluster")) for c in cands}
    assert sigs == {("random",)}, sigs                                   # the class this test is about
    assert not any(r == "homogeneous_cluster" for c in cands for r, _ in c.evidence), {c.tier for c in cands}
    assert all(c.tier == "H" for c in cands)
