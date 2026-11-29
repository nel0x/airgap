"""Random values kept under hash-like names or as anonymous hex: a value that cannot be the digest its name claims
(base64 of no digest length, hex in mixed case) is masked; real digests stay. All values are invented."""
from __future__ import annotations

import pytest

from test_rules_util import cand, classify, make_file


def _one(line: str, value: str, ident: str, rel: str = "settings.py", fmt: str = "code"):
    fi = make_file(rel, line, fmt=fmt)
    c = cand(fi, value, gens=("G1", "G5"), ident=ident)
    classify([c], [fi])
    return c


@pytest.mark.parametrize("ident,value", [
    ("build_id", "Zq8Rt2Lm9XpVc4Nb7Kw1Hj5Gf3Ds6Ae0Yu=="),          # 26 bytes: no digest length
    ("asset_rev", "Pk4Wn8Qz2Lx6Rv1Ty9Bm3Hc7Fd5Gs0Ja+E="),
    ("layout_hash", "Hq7Lm2Pz9Rk4Tw8Xb3Nc6V=="),                  # md5 length, but bits under the padding set
])
def test_base64_that_is_no_digest_under_hash_name_is_masked(ident, value):
    c = _one(f'{ident} = "{value}"\n', value, ident)
    assert c.tier == "S", c.evidence
    assert any(r == "not_a_digest" for r, _ in c.evidence)


@pytest.mark.parametrize("ident,value", [
    ("content_md5", "Hq7Lm2Pz9Rk4Tw8Xb3Nc6Q=="),                  # canonical base64 of 16 bytes
    ("layout_hash", "q3Vt8Wm1Lr6Zp0Xk2Hn5Bf9Cd4Gs7Aj1Ey3Ru6Ti8Oo="),  # canonical base64 of 32 bytes
])
def test_canonical_base64_digest_stays_kept(ident, value):
    c = _one(f'{ident} = "{value}"\n', value, ident)
    assert c.tier == "N", c.evidence


def test_nanoid_build_id_is_not_judged_as_fake_digest():
    # url-safe ids without '+', '/' or padding (nanoid, Next.js build ids) are not base64 digests to begin with
    c = _one('build_id = "kQf3x_9aB-Lm2Pz9Rk4Tw"\n', "kQf3x_9aB-Lm2Pz9Rk4Tw", "build_id")
    assert not any(r == "not_a_digest" for r, _ in c.evidence), c.evidence


def test_piece_of_fingerprint_is_not_judged_as_fake_digest():
    line = 'FP = "SHA256:Ab3dEfGh1jKlMn+pQrStUv/WxYz0123aBcD4eFgHiJk"\n'
    fi = make_file("keys.py", line)
    c = cand(fi, "Ab3dEfGh1jKlMn+pQrStUv", gens=("G1",), ident="sha256")
    classify([c], [fi])
    assert not any(r == "not_a_digest" for r, _ in c.evidence), c.evidence


@pytest.mark.parametrize("line,value,ident", [
    ('client.SetAuthToken("9f3Ab7C2d81eF4a6B05cD9e7F3a1b28C")\n', "9f3Ab7C2d81eF4a6B05cD9e7F3a1b28C", ""),
    ('layout_hash = "e4Cd91Fa07bE3c58dA26fB7e0C9a4d1F"\n', "e4Cd91Fa07bE3c58dA26fB7e0C9a4d1F", "layout_hash"),
])
def test_mixed_case_hex_is_masked(line, value, ident):
    c = _one(line, value, ident)
    assert c.tier == "S", c.evidence
    # the argument of a setter named like a credential is masked by the credential rule before this one is asked
    assert any(r in ("mixed_case_hex", "secret:cred_random") for r, _ in c.evidence), c.evidence


@pytest.mark.parametrize("value", ["9f3ab7c2d81ef4a6b05cd9e7f3a1b28c", "9F3AB7C2D81EF4A6B05CD9E7F3A1B28C"])
def test_single_case_hex_digest_stays_kept(value):
    c = _one(f'checksum = "{value}"\n', value, "checksum")
    assert c.tier == "N", c.evidence
    assert not any(r == "mixed_case_hex" for r, _ in c.evidence)
