"""The six context-dependent border cases of spec 3.6, with the deck's example values."""
from __future__ import annotations

from airgap.model import RepoProfile
from test_rules_util import b64, cand, classify, make_file, masked_values

ZONE = RepoProfile(internal_zones={"isarbyte.zone"}, public_exceptions={"www.isarbyte.zone"})


def test_password_as_second_positional_argument_is_secret():
    fi = make_file("db.py", 'conn = open_conn("db", 5432, "svc", "Summer2024!")\n')
    c = cand(fi, "Summer2024!", kind="credential", gens=("G1", "G9"), ident="open_conn")
    user = cand(fi, "svc", gens=("G1", "G9"), ident="open_conn")
    classify([c, user], [fi])
    assert c.features.get("positional") == "password"
    assert c.tier in ("S", "H")
    assert "Summer2024!" in masked_values([c, user], [fi])
    assert user.tier == "N"


def test_sha256_of_release_artifact_is_safe():
    fi = make_file("release.py", 'RELEASE_SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"\n')
    c = cand(fi, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", gens=("G1", "G5"),
             ident="RELEASE_SHA256")
    classify([c], [fi])
    assert c.verdict == "SAFE" and c.tier == "N"


def test_same_hex_shape_under_key_is_secret():
    hexv = "4c1e8a2f9b07d36e5a4c8b1f2e9d07a63b5c1e8f4a2d9b07c6e3f1a5d8b2c470"
    fi = make_file("vec.txt", f"Key = {hexv}\n", fmt="text")
    c = cand(fi, hexv, gens=("G1", "G5"), role="config_value", ident="Key")
    classify([c], [fi])
    assert c.verdict == "SECRET"


def test_host_in_internal_zone_is_secret():
    fi = make_file("hosts.yaml", "search: lyra.isarbyte.zone\n", fmt="yaml")
    c = cand(fi, "lyra.isarbyte.zone", kind="host", gens=("G10",), role="config_value", ident="search")
    classify([c], [fi], ZONE)
    assert c.verdict == "SECRET" and c.tier == "S"


def test_public_exception_in_internal_zone_is_safe():
    fi = make_file("hosts.yaml", "website: www.isarbyte.zone\n", fmt="yaml")
    c = cand(fi, "www.isarbyte.zone", kind="host", gens=("G10",), role="config_value", ident="website")
    classify([c], [fi], ZONE)
    assert c.verdict == "SAFE" and c.tier == "N"


def test_plain_words_under_credential_keyword_are_kept_by_rule():
    """Plain dictionary words under a credential name (no digits, no symbols beyond the joiner): about 3 % of
    this class are labelled secrets on the tuning folds and on the holdout, so the rules keep it instead of
    asking (a model that is right 4 times in 5 would mask a fifth of it)."""
    fi = make_file("promo.py", 'password = "spring-sale"\n')
    c = cand(fi, "spring-sale", kind="credential", gens=("G1", "G3"), ident="password")
    classify([c], [fi])
    assert c.tier == "N" and any(r == "cal:dictionary_phrase_under_credential" for r, _ in c.evidence), c.evidence
    assert masked_values([c], [fi]) == set()


def test_password_shaped_value_under_credential_keyword_is_not_kept_by_that_rule():
    fi = make_file("promo.py", 'password = "Spring&2031"\n')
    c = cand(fi, "Spring&2031", kind="credential", gens=("G1", "G3"), ident="password")
    classify([c], [fi])
    assert c.tier in ("S", "H") and not any(r == "cal:dictionary_phrase_under_credential" for r, _ in c.evidence)


def test_split_base64_token_masks_every_part():
    token = "sk-live-8f2a4c9e1b7d3f6a5c0e9b2d"
    enc = b64(token)
    a, b = enc[:11], enc[11:]
    fi = make_file("cfg.py", f'API = "{a}" + "{b}"\n')
    pa = cand(fi, a, kind="token", gens=("G8",), ident="API", group="split:cfg.py:6", decoded=token, encoding="b64")
    pb = cand(fi, b, kind="token", gens=("G8",), ident="API", group="split:cfg.py:6", decoded=token, encoding="b64")
    assert masked_values([pa, pb], [fi]) == {a, b}
