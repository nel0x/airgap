"""Names of keys versus key material, in files that list keys and test vectors. All values are invented."""
from __future__ import annotations

from test_core_locality import _mask

HEX = "5fb6e2a81c0d94b7f3a2c1e8d7b6a5f4e3d2c1b0a9f8e7d65c4b3a2918070615"


def test_short_label_in_an_asymmetric_key_field_is_a_reference():
    text = ("Title = modp group tests\n\n"
            "PrivateKey=modp3072-7\n"
            "PublicKey=modp3072-7-pub\n"
            "PrivPubKeyPair=modp3072-7:modp3072-7-pub\n\n"
            "Derive=modp3072-7\n"
            "PeerKey=modp3072-8-pub\n\n"
            "PrivateKey=CAROL_brainpool160r1\n"
            "PeerKey=DAVE_brainpool160r1_PUB\n")
    out = _mask("test/evp_demo.txt", text)
    for line in ("PrivateKey=modp3072-7", "PeerKey=modp3072-8-pub", "PublicKey=modp3072-7-pub",
                 "PrivateKey=CAROL_brainpool160r1", "PeerKey=DAVE_brainpool160r1_PUB"):
        assert line in out.split("\n"), line


def test_key_material_in_the_same_fields_is_still_masked():
    text = f"PrivateKey={HEX}\nprivate_key: 'kZ8qW2nX7vB4mL9pR3tY6uH1jD5fG0sAcE2xV8bN4mQ='\n"
    out = _mask("keys/demo.txt", text)
    assert HEX not in out and "kZ8qW2nX7vB4mL9pR3tY6uH1jD5fG0sAcE2xV8bN4mQ=" not in out


def test_long_random_hex_behind_a_name_that_says_nothing_is_masked_in_a_text_file():
    text = ("# vector 12\n"
            f"carrier_slot = {HEX}\n"
            "Plaintext = 00112233445566778899aabbccddeeff\n")
    out = _mask("vectors/demo.txt", text)
    assert HEX not in out and out.count("\n") == text.count("\n")
    assert out.split("\n")[1].startswith("carrier_slot = ")


def test_hex_under_a_hash_name_is_kept():
    text = f"sha256 = {HEX}\nchecksum: {HEX[:40]}\n"
    assert _mask("vectors/sums.txt", text) == text
