"""Two failure classes found on folds A-C (all values here are invented):

1. Obfuscated values made of random letters (few or no digits) under neutral or renamed identifiers. Their
   vowel ratio looks word-like, so the old vowel test kept them; they read as letter noise instead.
2. Values built from dictionary words plus a few digits (``reportqueue7``) were taken for random key material
   and failed closed; they are names.
"""
from __future__ import annotations

import pytest

from airgap import features as F
from test_rules_util import cand, classify, make_file

NOISE = ["qvorlkmbtaxe", "zwekfopru", "hgrafbvoxum", "plixqedarbo", "tsyrvukmejlo", "wrbnofqizdak"]
WORDS = ["calendarbox", "webhookurl", "timestamp", "sandbox", "keystore", "dockerfile", "username", "checkout",
         "netstat", "rollback", "stdout", "hostname", "dbname", "kubectl", "strftime", "postgresql", "filename"]


@pytest.mark.parametrize("v", NOISE)
def test_letter_noise_detects_random_letters(v):
    assert F.letter_noise(v)


@pytest.mark.parametrize("v", WORDS)
def test_letter_noise_spares_words_and_tech_terms(v):
    assert not F.letter_noise(v)


def test_letter_noise_rate_on_random_strings():
    import random
    import string
    rng = random.Random(7)
    vals = ["".join(rng.choice(string.ascii_lowercase) for _ in range(10)) for _ in range(500)]
    assert sum(map(F.letter_noise, vals)) / len(vals) > 0.7


@pytest.mark.parametrize("v", ["mailqueue2024", "reportqueue7", "nobodywouldeverguessthis4242",
                               "ledgerAccountLoader2", "orderBatch01"])
def test_word_compounds_with_digits_are_not_random(v):
    assert F.compound_cover(v) >= 0.7
    assert not F.is_random(v)


def test_random_alnum_is_not_a_compound():
    import random
    import string
    rng = random.Random(3)
    alpha = string.ascii_letters + string.digits
    vals = ["".join(rng.choice(alpha) for _ in range(16)) for _ in range(500)]
    assert sum(F.compound_cover(v) >= 0.7 for v in vals) <= 2


@pytest.mark.parametrize("ident,value", [("vault_phrase", "qvorlkmbtaxe"), ("mystery", "hgrafbvoxum"),
                                         ("opener", "tsyrvukmejlo")])
def test_random_letter_value_under_neutral_name_is_not_kept(ident, value):
    fi = make_file("svc.py", f'    {ident} = "{value}"\n')
    c = cand(fi, value, ident=ident)
    classify([c], [fi])
    assert c.tier in ("S", "H"), c.evidence


@pytest.mark.parametrize("ident,value", [("queue_name", "reportqueue7"), ("label", "mailqueue2024")])
def test_word_compound_under_neutral_name_is_kept(ident, value):
    fi = make_file("svc.py", f'    {ident} = "{value}"\n')
    c = cand(fi, value, ident=ident)
    classify([c], [fi])
    assert c.tier == "N", c.evidence
