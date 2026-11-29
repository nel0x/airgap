"""Round 5 / D3: damage in URL passwords, curl -u pairs, bearer tokens, token formats and PEM bodies.
Every value below is invented."""
from __future__ import annotations

import base64
import json

from airgap import io as aio, pipeline, profile, rules


def run(rel: str, text: str):
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {rel: fi}, profile.build([fi]))
    return cands


def verdict_of(cands, value: str) -> str:
    hits = [c for c in cands if c.value == value]
    assert hits, value
    return "SECRET" if any(c.verdict == "SECRET" for c in hits) else hits[0].verdict


def secret_values(cands) -> set[str]:
    return {c.value for c in cands if c.verdict == "SECRET"}


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


# ---------------------------------------------------------------- -u NAME:PASSWORD belongs to curl only

def test_user_flag_of_other_tools_is_no_credential():
    text = ("docker run -u 1000:1000 --rm img:latest\n"
            "kubectl config set-context dev --user=system:kube-proxy\n")
    cands = run("ci/build.sh", text)
    assert not any("G4" in c.generators for c in cands)


def test_curl_user_flag_still_found_on_continued_lines():
    text = "curl -s \\\n  -u deployer:Wq8Zr2Lm5Tx \\\n  https://artifacts.tannenhof.invalid/upload\n"
    cands = run("ci/upload.sh", text)
    assert verdict_of(cands, "Wq8Zr2Lm5Tx") == "SECRET"
    one = run("ci/upload2.sh", "curl --user deployer:Hv3Kp9Xs2Qa https://h.tannenhof.invalid\n")
    assert verdict_of(one, "Hv3Kp9Xs2Qa") == "SECRET"


# ---------------------------------------------------------------- URL passwords

def test_url_password_default_with_counter_or_variable_is_kept():
    text = ('a = "amqp://bob:letmein42@queue-host:5672"\n'
            'b = "https://ci:$DeployToken@git.tannenhof.invalid/repo.git"\n'
            'c = "redis://cache:qwerty7@cache-host:6379"\n')
    cands = run("app/settings.py", text)
    assert {"letmein42", "$DeployToken", "qwerty7"}.isdisjoint(secret_values(cands))


def test_url_password_with_real_value_is_still_masked():
    cands = run("app/settings.py", 'DB = "postgres://app:Fichte739@db-host/app"\n')
    assert verdict_of(cands, "Fichte739") == "SECRET"


# ---------------------------------------------------------------- bearer tokens

def test_bearer_followed_by_no_token_is_kept():
    text = ('h1 = {"Authorization": "Bearer ${Consts.ADMIN_TOKEN}"}\n'
            'h2 = {"Authorization": "Bearer my-token"}\n'
            'h3 = {"Authorization": "Bearer ' + _b64({"alg": "ES256"}) + '"}\n')
    cands = run("tests/test_client.py", text)
    assert not any(c.verdict == "SECRET" for c in cands), secret_values(cands)


def test_markdown_link_after_bearer_is_kept():
    cands = run("docs/auth.md", "See [the OAuth Bearer Token](#bearer-token-section) for details.\n")
    assert not any(c.verdict == "SECRET" for c in cands), secret_values(cands)


def test_real_bearer_token_is_masked():
    cands = run("app/client.py", 'H = {"Authorization": "Bearer Zk3pQ9rT2vLx8mN4bW7cY1Hd"}\n')
    assert any("Zk3pQ9rT2vLx8mN4bW7cY1Hd" in v for v in secret_values(cands))


# ---------------------------------------------------------------- token formats

def test_token_test_vectors_are_kept():
    unsigned = _b64({"typ": "JWT", "alg": "none"}) + "." + _b64({"sub": "demo-user", "iat": 1700000000}) + "."
    text = ('ZERO = "k3.local.' + "Q" * 40 + 'Rt7xq2"\n'
            'UNSIGNED = "' + unsigned + '"\n')
    cands = run("tests/vectors.py", text)
    assert not any(c.verdict == "SECRET" for c in cands), secret_values(cands)


def test_signed_jwt_is_still_masked():
    tok = _b64({"alg": "HS256", "typ": "JWT"}) + "." + _b64({"sub": "u-7731", "role": "ops"}) + \
        ".Xk2pL9qRz7Tv4Wm8Ns3Yb6Hc"
    cands = run("app/conf.py", 'SESSION = "' + tok + '"\n')
    assert verdict_of(cands, tok) == "SECRET"


# ---------------------------------------------------------------- PEM / PuTTY

def test_code_after_a_lone_begin_marker_is_not_key_body():
    text = ('<?php\n$pem = "-----BEGIN EC PRIVATE KEY-----\\n" . join("\\n", $chunks);\n'
            '$out = chunk_split($pem, 64, "\\n") . $tail;\n')
    cands = run("src/KeyFormat.php", text)
    assert not any(c.verdict == "SECRET" for c in cands), secret_values(cands)


def test_pem_body_with_short_last_line_is_masked():
    body = ["MIIEowIBAAKCAQEAq8vNz2LkT0wXr7mQ2pLs9Ab3Hk2LmP9qRsTv4Wm8Ns3Yb6Hc",
            "Xk2pL9qRz7Tv4Wm8Ns3Yb6HcMIIEowIBAAKCAQEAq8vNz2LkT0wXr7mQ2pLs9Ab3", "Ab3x=="]
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(body) + "\n-----END RSA PRIVATE KEY-----\n"
    cands = run("deploy/id_rsa", text)
    assert set(body) <= secret_values(cands)


def test_putty_mac_is_not_key_material():
    ppk = ("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\nAAAAC3NzaC1lZDI1NTE5\n"
           "Private-Lines: 1\nAAAAIGq7Lm2Xp9Rz4Tv8Wn3Kb5Hc\nPrivate-MAC: 5e1d9a07c3b24f68a1e0d7c9b3a25f41\n")
    cands = run("keys/deploy.ppk", ppk)
    assert verdict_of(cands, "AAAAIGq7Lm2Xp9Rz4Tv8Wn3Kb5Hc") == "SECRET"
    assert not any(c.kind == "private_key" and "5e1d9a07" in c.value for c in cands)
