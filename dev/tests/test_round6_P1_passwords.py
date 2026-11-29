"""Round 6 / P1: a short credential cut into string literals that '+' joins again on the same line is masked as a
whole, whatever the name it is assigned to says; prefixes, words and wrapped texts joined the same way stay.
All values are invented."""
from __future__ import annotations

import pytest

from airgap import io as aio, pipeline, profile, rules


def _run(rel: str, text: str) -> list:
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {rel: fi}, profile.build([fi]))
    return cands


def _tiers(cands, *values) -> dict:
    return {v: next(c.tier for c in cands if c.value == v) for v in values}


@pytest.mark.parametrize("rel,text,parts", [
    ("src/Setup.cs", 'class A {\n  void F() {\n    var hatch_word = "qbzrt" + "mv461";\n  }\n}\n',
     ("qbzrt", "mv461")),
    ("lib/conn.go", 'func f() {\n\tc := map[string][]byte{\n\t\t"pw": []byte("Kqzwpv" + "rT5mXa"),\n\t}\n}\n',
     ("Kqzwpv", "rT5mXa")),
    ("app/fixtures.js", "const opts = {\n  relay_note: 'xhvq' + 'tpl' + '82k',\n};\n", ("xhvq", "tpl", "82k")),
    ("tools/seed.py", "ARGS = {'cabin_lock': 'wbnoqe' + 'jyrpkt'}\n", ("wbnoqe", "jyrpkt")),
])
def test_credential_split_into_joined_literals_is_masked(rel, text, parts):
    cands = _run(rel, text)
    tiers = _tiers(cands, *parts)
    assert set(tiers.values()) == {"S"}, tiers
    assert all(any(r == "split_literal" for r, _ in c.evidence) for c in cands if c.value in parts)


@pytest.mark.parametrize("rel,text,parts", [
    ("src/api.js", 'const base = "https://" + "api.example.org";\n', ("https://", "api.example.org")),
    ("src/keys.js", 'var evt = "reset." + "handler";\n', ("reset.", "handler")),
    ("src/msg.py", 'GREETING = "Hello " + "world"\n', ("Hello ", "world")),
    ("src/route.go", 'func p() string {\n\treturn "/v2/" + "accounts"\n}\n', ("/v2/", "accounts")),
    ("src/name.ts", 'const tag = "build" + "Number";\n', ("build", "Number")),
    ("spec/login.rb", 'post(9, "pin:" + "Tq3vXw8zKp2LmR")\n', ("pin:",)),
])
def test_prefixes_words_and_paths_joined_with_plus_stay(rel, text, parts):
    cands = _run(rel, text)
    for c in cands:
        if c.value in parts:
            assert c.tier != "S", (c.value, c.evidence)
            assert not any(r == "split_literal" for r, _ in c.evidence)


def test_pieces_joined_through_a_variable_are_no_literal_split():
    # the second piece is a name bound on another line: no explicit literal + literal on one line
    text = 'SUFFIX = "mv461"\nhatch_word = "qbzrt" + SUFFIX\n'
    cands = _run("src/conf.py", text)
    assert not any(r == "split_literal" for c in cands for r, _ in c.evidence)


def test_long_split_text_is_not_judged_by_this_rule():
    a, b = "Zq8Rt2Lm9XpVc4Nb7Kw1Hj5Gf3Ds6Ae0Yu1Ir", "Wq3Ep7Ty2Uo9Pa4Sd6Fg8Hj1Kl5Zx0Cv3Bn7Mm2"
    cands = _run("src/blob.js", f'const blob = "{a}" + "{b}";\n')
    assert not any(r == "split_literal" for c in cands for r, _ in c.evidence)
