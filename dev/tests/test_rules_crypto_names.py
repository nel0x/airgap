"""Names of algorithms, public derivation fields, word tables and assembler operands are not key material.
All values are invented."""
from __future__ import annotations

import pytest

from test_core_locality import _mask

KEY = "kZ8qW2nX7vB4mL9pR3tY6uH1"


@pytest.mark.parametrize("line", ["Key = RSA-2048", "cipher: aes-256-gcm", "Key = DSA-2048-224", "curve = secp256k1",
                                  "key_type: ed25519", "mac = HMAC-SHA256"])
def test_an_algorithm_name_under_a_key_like_name_is_kept(line):
    text = f"# parameters\n{line}\nKey = {KEY}\n"
    out = _mask("conf/params.txt", text).split("\n")
    assert out[1] == line
    assert KEY not in out[2]


def test_a_real_value_that_only_starts_like_an_algorithm_is_still_masked():
    text = "api_key = aes9Kq2ZxW7vBn4mLp8RtY3u\n"
    assert "aes9Kq2ZxW7vBn4mLp8RtY3u" not in _mask("conf/app.txt", text)


def test_info_field_of_a_key_derivation_is_public_and_the_key_is_not():
    hexv = "5fb6e2a81c0d94b7f3a2c1e8d7b6a5f4e3d2c1b0"
    text = f"Ctrl.hexinfo = hexinfo:{hexv}\nrelease_info = {hexv[:32]}\n"
    assert _mask("vectors/kdf.txt", text) == text


def test_table_of_machine_words_and_assembler_operands_are_code():
    text = ("my $code = <<'___';\n"
            ".Lconst:\n"
            ".long\t0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5\n"
            "\tmovq\t%xmm8,%rbx\n"
            "\tjnz\t.Lloop_ssse3\n"
            "___\n")
    assert _mask("crypto/gen.pl", text) == text
