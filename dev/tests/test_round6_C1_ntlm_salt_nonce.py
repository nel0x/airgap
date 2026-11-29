"""NTLM / Negotiate exchange tokens and run-together salt / nonce names. All values are invented."""
from __future__ import annotations

import base64
import random
import struct

import pytest

from airgap import features as F
from test_rules_util import cand, classify, make_file


def _rand_b64(n: int, seed: int) -> str:
    r = random.Random(seed)
    return base64.b64encode(bytes(r.randrange(256) for _ in range(n))).decode()


def _one(line: str, value: str, ident: str = "", rel: str = "fixtures/exchange.xml", fmt: str = "xml",
         gens=("G5",)):
    fi = make_file(rel, line, fmt=fmt)
    c = cand(fi, value, gens=gens, ident=ident)
    classify([c], [fi])
    return c


@pytest.mark.parametrize("scheme,header", [("NTLM", "WWW-Authenticate"), ("Negotiate", "Proxy-Authorization"),
                                           ("ntlm", "X-Upstream-Auth")])
def test_token_after_ntlm_or_negotiate_scheme_is_masked(scheme, header):
    tok = _rand_b64(90, 11)
    c = _one(f'  <hdr name="{header}">{scheme} {tok}</hdr>\n', tok, ident="hdr")
    assert c.tier == "S", c.evidence
    assert any(r == "secret:auth_exchange" for r, _ in c.evidence), c.evidence


@pytest.mark.parametrize("line,value", [
    ("  <note>Negotiate encryption before the handshake</note>\n", "encryption"),
    ("  <cap>NTLM SupportedOnThisHostNow</cap>\n", "SupportedOnThisHostNow"),
])
def test_words_after_scheme_names_are_not_tokens(line, value):
    c = _one(line, value, ident="note")
    assert not any(r == "secret:auth_exchange" for r, _ in c.evidence), c.evidence


def test_ntlm_authenticate_message_is_masked_without_scheme():
    msg = base64.b64encode(b"NTLMSSP\x00" + struct.pack("<I", 3) + bytes((i * 29 + 5) % 256 for i in range(80)))
    msg = msg.decode()
    c = _one(f'type3_reply = "{msg}"\n', msg, ident="type3_reply", rel="tests/ntlm_case.py", fmt="code",
             gens=("G1", "G5"))
    assert c.tier == "S", c.evidence
    assert any(r == "secret:auth_exchange" for r, _ in c.evidence), c.evidence


def test_ntlm_negotiate_message_alone_is_not_forced():
    # type 1 carries only flags: the signature alone does not make it a secret
    msg = base64.b64encode(b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0xa2088207) + b"\x00" * 16)
    msg = msg.decode()
    c = _one(f'type1 = "{msg}"\n', msg, ident="type1", rel="tests/ntlm_case.py", fmt="code", gens=("G1", "G5"))
    assert not any(r == "secret:auth_exchange" for r, _ in c.evidence), c.evidence


@pytest.mark.parametrize("ident", ["pwsalt", "authnonce", "noncesalt", "sessionSaltvalue"])
def test_run_together_salt_and_nonce_names_are_weak_credentials(ident):
    assert F.ident_semantics(ident)[0] == "cred_weak"


@pytest.mark.parametrize("ident,sem", [("nonce_length", "metadata"), ("salt_rounds_count", "metadata"),
                                       ("announcement", "neutral")])
def test_salt_and_nonce_metadata_and_lookalikes_unchanged(ident, sem):
    got = F.ident_semantics(ident)[0]
    assert got == sem or (sem == "neutral" and got not in ("cred_weak", "cred_strong")), got


def test_random_value_under_run_together_nonce_name_is_masked():
    v = "Rk7Qw2Zp9Lx4Vb8Nc3Ht6Yj1"
    c = _one(f"authnonce: {v}\n", v, ident="authnonce", rel="conf/app.yml", fmt="yaml", gens=("G1", "G5"))
    assert c.tier == "S", c.evidence
