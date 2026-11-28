"""Failure class from folds A-C: IBANs whose check digits do not pass mod-97 (generated or mistyped account
numbers) were dropped by G11 and then kept. The exact national length is specific enough; the checksum is not
required. Values are invented."""
from __future__ import annotations

from airgap.candidates import pii
from test_rules_util import cand, make_file, masked_values

BAD_CHECKSUM_DE = "DE11734401298830017265"     # German length (22), mod-97 fails
BAD_CHECKSUM_SPACED = "NL07 ZXCV 0417 2290 18"   # Dutch length (18) with spaces, mod-97 fails


def test_invalid_checksum_still_wellformed():
    assert not pii.iban_valid(BAD_CHECKSUM_DE)
    assert not pii.iban_valid(BAD_CHECKSUM_SPACED.replace(" ", ""))


def test_g11_proposes_iban_without_valid_checksum():
    text = f"Refunds for the supplier go to {BAD_CHECKSUM_DE}.\nOr {BAD_CHECKSUM_SPACED} as fallback.\n"
    kinds = {text[s:e]: k for s, e, k in pii.scan_plain(text)}
    assert kinds.get(BAD_CHECKSUM_DE) == "iban"
    assert kinds.get(BAD_CHECKSUM_SPACED) == "iban"


def test_g11_ignores_wrong_length_and_codes():
    text = "build DE1173440129 and ZZ11734401298830017265 and DE117344012988300172651\n"
    assert not [k for _, _, k in pii.scan_plain(text) if k == "iban"]


def test_iban_without_valid_checksum_is_masked_in_prose():
    fi = make_file("notes.md", f"Refunds for the supplier go to {BAD_CHECKSUM_DE}.\n", fmt="markdown", role="docs")
    c = cand(fi, BAD_CHECKSUM_DE, kind="iban", gens=("G11",), role="prose")
    assert BAD_CHECKSUM_DE in masked_values([c], [fi])


def test_example_word_in_the_next_clause_does_not_spare_the_iban():
    text = (f"Payouts over 2k go to {BAD_CHECKSUM_DE}; the sample account from the bank docs is "
            "GB82WEST12345698765432.\n")
    fi = make_file("notes.md", text, fmt="markdown", role="docs")
    c1 = cand(fi, BAD_CHECKSUM_DE, kind="iban", gens=("G11",), role="prose")
    c2 = cand(fi, "GB82WEST12345698765432", kind="iban", gens=("G11",), role="prose")
    masked = masked_values([c1, c2], [fi])
    assert BAD_CHECKSUM_DE in masked
    assert "GB82WEST12345698765432" not in masked
