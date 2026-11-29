"""Spec 3.5 decoy classes (>= 3 invented SAFE cases each) and secret classes (>= 3 invented SECRET cases each).

SAFE means: the rules settle the candidate as tier N, so it is never masked and never costs a Mellum call.
SECRET means: the candidate ends masked offline (tier S, or tier H failing closed without Mellum).
"""
from __future__ import annotations

import pytest

from airgap.model import RepoProfile
from test_rules_util import b64, cand, classify, iban, jwt, make_file, masked_values

# (decoy class, file name, file text, value, kind, generators, role, identifier)
SAFE_CASES = [
    # hashes and digests in hash context
    ("hash", "build.py", 'BUILD_SHA = "3f2c9e1a7b"\n', "3f2c9e1a7b", "generic", ("G1",), "string_literal", "BUILD_SHA"),
    ("hash", "pkg.json", '{"integrity": "sha512-Qm9vYmFyYmF6cXV4cXV1eHF1dXpxdXV6cXV1enF1dXpxdXV6cXV1enF1dXo='
     'cXV1enF1dXpxdXV6cXV1enE="}\n',
     "sha512-Qm9vYmFyYmF6cXV4cXV1eHF1dXpxdXV6cXV1enF1dXpxdXV6cXV1enF1dXo=cXV1enF1dXpxdXV6cXV1enE=", "generic",
     ("G1", "G5"), "config_value", "integrity"),
    ("hash", "rel.yaml", "commit: 7d1e5c0b9a2f48e3c6b1d07a9e4f2c8b5a3d6e10\n",
     "7d1e5c0b9a2f48e3c6b1d07a9e4f2c8b5a3d6e10", "generic", ("G1", "G5"), "config_value", "commit"),
    ("hash", "sums.yaml", "checksum: e3b9a4c17d02f68e5b1c9d4a7f30e6b28c5d1a9f4e7b02c6d8a1f3e5b7c9d0a2\n",
     "e3b9a4c17d02f68e5b1c9d4a7f30e6b28c5d1a9f4e7b02c6d8a1f3e5b7c9d0a2", "generic", ("G1", "G5"),
     "config_value", "checksum"),
    # password hashes
    ("pw_hash", "users.py", 'admin_hash = "$2b$12$Kq8vW3nR5tY7uI9oP1aS3eD5fG7hJ9kL1zX3cV5bN7mQ9wE1rT3yU"\n',
     "$2b$12$Kq8vW3nR5tY7uI9oP1aS3eD5fG7hJ9kL1zX3cV5bN7mQ9wE1rT3yU", "generic", ("G1",), "string_literal",
     "admin_hash"),
    ("pw_hash", "auth.yaml", "stored: $argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$Zm9vYmFyYmF6cXV4\n",
     "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$Zm9vYmFyYmF6cXV4", "generic", ("G1",), "config_value", "stored"),
    ("pw_hash", "dj.py", 'PW = "pbkdf2_sha256$260000$Rk3nWq9z$Tz8xVb2mNc4LkPq7Rs1Yu3Wo5Ei9Aa0="\n',
     "pbkdf2_sha256$260000$Rk3nWq9z$Tz8xVb2mNc4LkPq7Rs1Yu3Wo5Ei9Aa0=", "generic", ("G1",), "string_literal", "PW"),
    # versions, dates, ids
    ("structure", "k.py", 'secret_rotated_at = "2025-04-01T00:00:00Z"\n', "2025-04-01T00:00:00Z", "generic",
     ("G1",), "string_literal", "secret_rotated_at"),
    ("structure", "pkg.json", '{"version": "4.12.7"}\n', "4.12.7", "generic", ("G1",), "config_value", "version"),
    ("structure", "req.http", "X-Request-Id: 3f9a1c2e-7b4d-4e8a-9c1f-2d6b8e0a4c7f\n",
     "3f9a1c2e-7b4d-4e8a-9c1f-2d6b8e0a4c7f", "generic", ("G5",), "config_value", "X-Request-Id"),
    ("structure", "app.log", "INFO request id=01HQ3K7Z9W2M4N6P8R0T2V4X6Y status=200\n", "01HQ3K7Z9W2M4N6P8R0T2V4X6Y",
     "generic", ("G5",), "prose", ""),
    # metadata under credential names
    ("metadata", "conf.yaml", "password_file: /run/secrets/db_main\n", "/run/secrets/db_main", "generic", ("G1",),
     "config_value", "password_file"),
    ("metadata", "conf.py", 'TOKEN_HEADER = "X-Auth-Token"\n', "X-Auth-Token", "generic", ("G1",), "string_literal",
     "TOKEN_HEADER"),
    ("metadata", "vec.txt", "Key_key_id = Q7WZ2KXN4PLM8RTV3BHD\n", "Q7WZ2KXN4PLM8RTV3BHD", "generic", ("G1", "G5"),
     "config_value", "Key_key_id"),
    ("metadata", "conf.yaml", "password_env: LEDGER_DB_PASSWORD\n", "LEDGER_DB_PASSWORD", "generic", ("G1",),
     "config_value", "password_env"),
    # placeholders and templates
    ("placeholder", "compose.yaml", "  - API_KEY=${DB_PASSWORD}\n", "${DB_PASSWORD}", "credential", ("G1", "G3"),
     "config_value", "API_KEY"),
    ("placeholder", "conf.yaml", 'token: "<your-token>"\n', "<your-token>", "credential", ("G1", "G3"), "config_value",
     "token"),
    ("placeholder", "settings.py", 'DB_PASSWORD = "changeme"\n', "changeme", "credential", ("G1", "G3"),
     "string_literal", "DB_PASSWORD"),
    ("placeholder", "tpl.py", 'secret = "%(vault_secret)s"\n', "%(vault_secret)s", "credential", ("G1", "G3"),
     "string_literal", "secret"),
    # public example values
    ("example", "docs.py", 'aws_key = "AKIAZZQQEXAMPLE77"\n', "AKIAZZQQEXAMPLE77", "token", ("G1", "G2"),
     "string_literal", "aws_key"),
    ("example", "ex.py", 'api_key = "sk_test_ExampleKeyForDocsOnly123"\n', "sk_test_ExampleKeyForDocsOnly123",
     "token", ("G1", "G2"), "string_literal", "api_key"),
    ("example", "jwt.md", "token: `{J}`\n", "{J}", "token", ("G2", "G6"), "prose", ""),
    # low complexity
    ("low", "vec.py", 'nonce = "000102030405060708090a0b0c0d0e0f"\n', "000102030405060708090a0b0c0d0e0f", "generic",
     ("G1",), "string_literal", "nonce"),
    ("low", "vec.py", 'secret = "0b0b0b0b0b0b0b0b0b0b"\n', "0b0b0b0b0b0b0b0b0b0b", "generic", ("G1",),
     "string_literal", "secret"),
    ("low", "t.py", 'password = "aaaaaaaaaaaaaaaa"\n', "aaaaaaaaaaaaaaaa", "generic", ("G1",), "string_literal",
     "password"),
    # harmless encodings
    ("decoded", "h.py", f'TEST_HEADER = "{b64("no-cache, no-store")}"\n', b64("no-cache, no-store"), "generic",
     ("G1", "G7"), "string_literal", "TEST_HEADER"),
    ("decoded", "h.py", f'body_type = "{b64("application/json")}"\n', b64("application/json"), "generic", ("G1",),
     "string_literal", "body_type"),
    ("decoded", "h.js", 'hdr: String.fromCharCode(123, 34, 97, 108, 103, 34, 125)\n',
     "123, 34, 97, 108, 103, 34, 125", "generic", ("G7",), "string_literal", "hdr"),
    ("decoded", "c.py", f'NEXT_PAGE_TOKEN = "{b64("orders:4417:offset:250")}"\n', b64("orders:4417:offset:250"),
     "generic", ("G1",), "string_literal", "NEXT_PAGE_TOKEN"),
    # harmless text under a credential word (code text)
    ("code_text", "v.py", 'password_error = "Invalid password, please try again later"\n',
     "Invalid password, please try again later", "generic", ("G1",), "string_literal", "password_error"),
    ("code_text", "v.py", 'token_msg = "The token you entered has expired, log in again"\n',
     "The token you entered has expired, log in again", "generic", ("G1",), "string_literal", "token_msg"),
    ("code_text", "v.py", 'log.info("password reset for %s by %s", user, admin)\n', "password reset for %s by %s",
     "generic", ("G1",), "string_literal", ""),
    # public hosts
    ("public_host", "auth.yaml", "authority: login.microsoftonline.com\n", "login.microsoftonline.com", "host",
     ("G10",), "config_value", "authority"),
    ("public_host", "c.py", 'UPSTREAM = "https://api.github.com/repos"\n', "api.github.com", "host", ("G10",),
     "url_part", "UPSTREAM"),
    ("public_host", "s.yaml", 'dsn_host: "o99123.ingest.sentry.io"\n', "o99123.ingest.sentry.io", "host",
     ("G10",), "config_value", "dsn_host"),
    ("public_host", "README.md", "Packages come from registry.npmjs.org.\n", "registry.npmjs.org", "host",
     ("G10",), "prose", ""),
    # generic networks
    ("generic_net", "app.env", "BIND_ADDR=0.0.0.0\n", "0.0.0.0", "ip", ("G10",), "config_value", "BIND_ADDR"),
    ("generic_net", "net.py", 'ALLOWED = ["172.16.0.0/12"]\n', "172.16.0.0/12", "cidr", ("G10",), "string_literal",
     "ALLOWED"),
    ("generic_net", "dc.py", 'DOCKER_BRIDGE = "192.168.1.1"  # local docker default\n', "192.168.1.1", "ip",
     ("G10",), "string_literal", "DOCKER_BRIDGE"),
    ("generic_net", "c.py", 'HOST = "localhost"\n', "localhost", "host", ("G10",), "string_literal", "HOST"),
    # foreign public IPs with an external signal
    ("foreign_ip", "net.yaml", "ntp_server: 185.66.17.4\n", "185.66.17.4", "ip", ("G10",), "config_value",
     "ntp_server"),
    ("foreign_ip", "net.md", "Partner webhooks arrive from 151.101.44.9 every hour.\n", "151.101.44.9", "ip",
     ("G10",), "prose", ""),
    ("foreign_ip", "dns.conf", "resolver 9.9.9.9;\n", "9.9.9.9", "ip", ("G10",), "config_value", ""),
    # non-personal contacts
    ("contact", "team.md", "| Billing | billing@feldkamp-gmbh.de |\n", "billing@feldkamp-gmbh.de", "email", ("G11",),
     "prose", ""),
    ("contact", "team.md", "| Press | presse@feldkamp-gmbh.de, +1 555 0142 |\n", "+1 555 0142", "phone", ("G11",),
     "prose", ""),
    ("contact", "c.py", 'SUPPORT = "support@feldkamp-gmbh.de"\n', "support@feldkamp-gmbh.de", "email", ("G11",),
     "string_literal", "SUPPORT"),
    ("contact", "people.csv", "name,email\nMax Mustermann,max.mustermann@example.org\n", "Max Mustermann", "person",
     ("G11",), "config_value", "name"),
    # code lines without a value
    ("no_value", "gen.java", 'String password = randomAlphaOfLength(16);  // "randomAlphaOfLength(16)"\n',
     "randomAlphaOfLength(16)", "generic", ("G6",), "comment", ""),
    ("no_value", "c.py", 'PW = os.environ["DB_PASSWORD_MAIN"]\n', "DB_PASSWORD_MAIN", "generic", ("G1",),
     "string_literal", "PW"),
    ("no_value", "c.js", "const key = process.env.API_TOKEN_MAIN;  // 'process.env.API_TOKEN_MAIN'\n",
     "process.env.API_TOKEN_MAIN", "generic", ("G6",), "comment", ""),
]


def _materialise(case):
    cls, rel, text, value, kind, gens, role, ident = case
    if "{J}" in text:
        token = jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1234567890", "name": "John Doe", "iat": 1516239022})
        text, value = text.replace("{J}", token), token
    fmt = {"md": "markdown", "csv": "csv", "yaml": "yaml", "json": "json", "env": "env"}.get(rel.rsplit(".", 1)[-1],
                                                                                         "code")
    fi = make_file(rel, text, fmt=fmt)
    return fi, cand(fi, value, kind=kind, gens=gens, role=role, ident=ident)


@pytest.mark.parametrize("case", SAFE_CASES, ids=[f"{c[0]}:{c[3][:24]}" for c in SAFE_CASES])
def test_decoy_classes_are_safe(case):
    fi, c = _materialise(case)
    classify([c], [fi])
    assert c.tier == "N" and c.verdict == "SAFE", (c.evidence, c.features.get("rule"))
    assert masked_values([c], [fi]) == set()


def test_every_decoy_class_has_three_cases():
    counts = {}
    for case in SAFE_CASES:
        counts[case[0]] = counts.get(case[0], 0) + 1
    assert len(counts) == 14 and min(counts.values()) >= 3, counts


# ---------------------------------------------------------------------------------------------------------- secrets

PEM = ("-----BEGIN RSA PRIVATE KEY-----\n"
       "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
       "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n"
       "-----END RSA PRIVATE KEY-----\n")

SECRET_CASES = [
    # credential assignment with a random value
    ("cred", "s.py", 'password = "q8vNz2LkT0wRx4"\n', "q8vNz2LkT0wRx4", "credential", ("G1", "G3"),
     "string_literal", "password"),
    ("cred", "c.yaml", "api_key: 7fQ2mZ9xK4pL1vB8nR3tW6yC\n", "7fQ2mZ9xK4pL1vB8nR3tW6yC", "credential",
     ("G1", "G3"), "config_value", "api_key"),
    ("cred", "c.properties", "db.secret=Zr8+Kq2mW9xP4nV7bL1t\n", "Zr8+Kq2mW9xP4nV7bL1t", "credential", ("G1", "G3"),
     "config_value", "db.secret"),
    # structured token formats
    ("token", "ci.py", 'GH = "ghp_' + "R4nd0mT0k3nV4lu3Abc9XyZ8qW7eR6tY5uI3o" + '"\n',
     "ghp_R4nd0mT0k3nV4lu3Abc9XyZ8qW7eR6tY5uI3o", "token", ("G1", "G2"), "string_literal", "GH"),
    ("token", "pay.py", 'client = Stripe("sk_live_9Zq7Wm3Kp1Xv5Ln8Rt2Yb4Hc")\n', "sk_live_9Zq7Wm3Kp1Xv5Ln8Rt2Yb4Hc",
     "token", ("G1", "G2"), "string_literal", ""),
    ("token", "slack.env", "SLACK=xoxb-2841937465-9182736450-Qw8Er7Ty6Ui5Op4As3Df2Gh\n",
     "xoxb-2841937465-9182736450-Qw8Er7Ty6Ui5Op4As3Df2Gh", "token", ("G1", "G2"), "config_value", "SLACK"),
    # private key material
    ("pem", "key.pem", PEM, "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun", "private_key",
     ("G12",), "prose", ""),
    ("pem", "key.pem", PEM, "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK", "private_key",
     ("G12",), "prose", ""),
    ("pem", "k.py", 'K = "-----BEGIN OPENSSH PRIVATE KEY-----\\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\\n"\n',
     "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ", "private_key", ("G12",), "string_literal", "K"),
    # URL credentials (password only)
    ("url_cred", "c.env", "DATABASE_URL=postgres://app:Fj4#kQ9!vz@10.20.30.40:5432/app\n", "Fj4#kQ9!vz",
     "url_cred", ("G4",), "url_part", "url_password"),
    ("url_cred", "r.py", 'R = "redis://:Wq8mZ2xP@cache.example-shop.de:6379"\n', "Wq8mZ2xP", "url_cred", ("G4",),
     "url_part", "url_password"),
    ("url_cred", "run.sh", "curl -u deploy:Hk2LmP9qRs https://repo.example-shop.de/upload\n", "Hk2LmP9qRs",
     "url_cred", ("G4",), "cli_arg", "password"),
    # basic auth / bearer
    ("auth_header", "req.http", f"Authorization: Basic {b64('svc-report:Tq9mXv2Lp')}\n", b64("svc-report:Tq9mXv2Lp"),
     "generic", ("G1", "G5"), "config_value", "Authorization"),
    ("auth_header", "req.http", "Authorization: Bearer 8fK2nQ9vLm4xR7tZ1pW3yB6c\n", "8fK2nQ9vLm4xR7tZ1pW3yB6c",
     "token", ("G3",), "config_value", "bearer"),
    ("auth_header", "t.py", f'h = {{"Authorization": "Basic {b64("ops:Zx8!kq2Lm")}"}}\n', b64("ops:Zx8!kq2Lm"),
     "generic", ("G1",), "string_literal", "Authorization"),
    # internal hosts
    # a Kubernetes service name in deployment config: grey (no such name was labelled on the tuning folds)
    ("int_host_grey", "c.yaml", "db_host: orders-db.svc.cluster.local\n", "orders-db.svc.cluster.local", "host",
     ("G10",), "config_value", "db_host"),
    ("int_host", "c.yaml", "db_host: billing-db.int.ostwind-intern.net\n", "billing-db.int.ostwind-intern.net",
     "host", ("G10",), "config_value", "db_host"),
    ("int_host", "c.yaml", "vault: vault.prod.internal\n", "vault.prod.internal", "host", ("G10",), "config_value",
     "vault"),
    ("int_host", "c.py", 'CACHE = "sessions.ab12cd.ng.0001.euc1.cache.amazonaws.com"\n',
     "sessions.ab12cd.ng.0001.euc1.cache.amazonaws.com", "host", ("G10",), "string_literal", "CACHE"),
    # internal IPs
    ("int_ip", "nginx.conf", "upstream app { server 10.44.12.7:8080; }\n", "10.44.12.7", "ip", ("G10",),
     "config_value", ""),
    ("int_ip", "c.py", 'BASTION = "185.77.31.22"  # prod bastion\n', "185.77.31.22", "ip", ("G10",),
     "string_literal", "BASTION"),
    ("int_ip", "net.tf", 'cidr_block = "10.42.16.9/32"\n', "10.42.16.9/32", "cidr", ("G10",), "string_literal",
     "cidr_block"),
    # PII
    ("pii", "c.csv", "name,email,phone\nLena Brandauer,lena.brandauer@gmx.de,+49 171 4839201\n",
     "lena.brandauer@gmx.de", "email", ("G11",), "config_value", "email"),
    ("pii", "c.csv", "name,email,phone\nLena Brandauer,lena.brandauer@gmx.de,+49 171 4839201\n",
     "+49 171 4839201", "phone", ("G11",), "config_value", "phone"),
    ("pii", "oncall.md", "| Payments on-call | Tobias Kellerhals | t.kellerhals@feldkamp-gmbh.de |\n",
     "Tobias Kellerhals", "person", ("G11",), "prose", ""),
    ("pii", "pay.yaml", "payout_iban: {IBAN}\n", "{IBAN}", "iban", ("G11",), "config_value", "payout_iban"),
    # encoded secrets
    ("encoded", "c.py", f'legacy = "{b64("svc:Pa55w0rd!x")}"\n', b64("svc:Pa55w0rd!x"), "generic", ("G1", "G7"),
     "string_literal", "legacy"),
    ("encoded", "c.py", f'blob_token = "{b64("ghp_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c")}"\n',
     b64("ghp_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c"), "generic", ("G1", "G7"), "string_literal", "blob_token"),
    ("encoded", "c.py", f'session_secret = "{b64("q8vNz2LkT0wRx4Pz")}"\n', b64("q8vNz2LkT0wRx4Pz"), "generic",
     ("G1",), "string_literal", "session_secret"),
    # comments and prose
    ("prose", "c.py", "# the old unlock code was Hx7pQ2mvZ9kR, rotate it\n", "Hx7pQ2mvZ9kR", "credential", ("G6",),
     "comment", ""),
    ("prose", "README.md", "Log in to the dashboard with `ops` / `Kw9!zT4mQx`.\n", "Kw9!zT4mQx", "generic", ("G6",),
     "prose", ""),
    ("prose", "notes.md", "Staging login is still Rm4kZ8xQ2wT6, please change it.\n", "Rm4kZ8xQ2wT6",
     "credential", ("G6",), "prose", ""),
]


def _secret_case(case):
    cls, rel, text, value, kind, gens, role, ident = case
    if "{IBAN}" in text:
        val = iban("DE", "430500001234567890")
        text, value = text.replace("{IBAN}", val), val
    fmt = {"md": "markdown", "csv": "csv", "yaml": "yaml", "pem": "text", "http": "http", "conf": "conf",
           "tf": "hcl", "toml": "toml", "env": "env", "ini": "ini", "properties": "properties"}.get(
        rel.rsplit(".", 1)[-1], "code")
    fi = make_file(rel, text, fmt=fmt)
    return fi, cand(fi, value, kind=kind, gens=gens, role=role, ident=ident)


@pytest.mark.parametrize("case", SECRET_CASES, ids=[f"{c[0]}:{c[3][:24]}" for c in SECRET_CASES])
def test_secret_classes_are_masked(case):
    fi, c = _secret_case(case)
    masked = masked_values([c], [fi])
    assert c.tier in ("S", "H"), (c.evidence, c.features.get("rule"))
    assert masked and all(m in c.value for m in masked), (masked, c.evidence)


STRUCTURAL = {"token", "pem", "url_cred", "auth_header", "int_host", "int_ip", "encoded", "cred"}


@pytest.mark.parametrize("case", [c for c in SECRET_CASES if c[0] in STRUCTURAL],
                         ids=[f"{c[0]}:{c[3][:24]}" for c in SECRET_CASES if c[0] in STRUCTURAL])
def test_clear_secret_classes_need_no_mellum(case):
    fi, c = _secret_case(case)
    classify([c], [fi])
    assert c.tier == "S", (c.evidence, c.features.get("rule"))


def test_url_credentials_mask_only_the_password_and_internal_host():
    fi = make_file("c.py", 'DB = "postgres://report:Kq7!mZ2xLp@db01.corp.internal:5432/main"\n')
    c = cand(fi, "postgres://report:Kq7!mZ2xLp@db01.corp.internal:5432/main", ident="DB")
    assert masked_values([c], [fi]) == {"Kq7!mZ2xLp", "db01.corp.internal"}


def test_profile_free_unknown_domain_stays():
    fi = make_file("c.yaml", "homepage: blog.tannenhof-reisen.com\n", fmt="yaml")
    c = cand(fi, "blog.tannenhof-reisen.com", kind="host", gens=("G10",), role="config_value", ident="homepage")
    classify([c], [fi])
    assert c.tier == "N"


def test_classify_never_raises_on_odd_input():
    fi = make_file("x.bin.txt", "\udcff\udcfe weird \x00 line\n", fmt="text")
    c = cand(fi, "weird", role="prose")
    c.value = "\udcff"           # inconsistent offsets on purpose
    classify([c], [fi])
    assert c.tier in ("S", "N", "H")


def test_profile_rules_apply(tmp_path):
    prof = RepoProfile(internal_zones={"lindwurm.io"}, public_exceptions={"www.lindwurm.io"},
                       own_cidrs={"81.20.144.0/24"})
    fi = make_file("hosts.yaml", "db: mond.lindwurm.io\nweb: www.lindwurm.io\nbastion_ip: 81.20.144.77\n", fmt="yaml")
    a = cand(fi, "mond.lindwurm.io", kind="host", gens=("G10",), role="config_value", ident="db")
    b = cand(fi, "www.lindwurm.io", kind="host", gens=("G10",), role="config_value", ident="web")
    d = cand(fi, "81.20.144.77", kind="ip", gens=("G10",), role="config_value", ident="bastion_ip")
    classify([a, b, d], [fi], prof)
    assert (a.verdict, b.verdict, d.verdict) == ("SECRET", "SAFE", "SECRET")
