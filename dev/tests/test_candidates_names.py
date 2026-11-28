"""Person names with letters outside ASCII in name-labelled fields."""
import unicodedata

from airgap import candidates, lexers
from airgap.candidates import pii
from test_lexers_helpers import mk


def persons(rel, text):
    fi = mk(rel, text)
    cs = candidates.generate(fi, lexers.lex(fi))
    return {fi.text[c.start:c.end] for c in cs if c.kind == "person"}


def test_accented_and_decomposed_names_in_labelled_fields():
    names = ["José García", "Zoë Müller-Åberg", "Łukasz Kowalski", "Renée O'Brien", "Søren Kierkegård", "Ana María Núñez"]
    for nm in names:
        for form in ("NFC", "NFD"):
            v = unicodedata.normalize(form, nm)
            for key in ("owner", "contact", "author", "name", "on-call", "reviewer"):
                got = persons("c.yaml", f"{key}: {v}\n")
                assert v in got, (key, form, nm, got)


def test_offsets_are_original_and_cover_whole_name():
    v = unicodedata.normalize("NFD", "Zoë Müller")
    text = f"owner:   {v} <z.mueller@acme-test.org>\n"
    fi = mk("c.yaml", text)
    cs = [c for c in candidates.generate(fi, lexers.lex(fi)) if c.kind == "person"]
    assert [(c.value, text.index(c.value)) for c in cs] == [(v, 9)]


def test_product_display_names_are_not_people():
    for v in ("PostgreSQL Server", "Zürich Metrics Portal", "ÜberCache Service", "AWS Gateway", "Åland Dashboard"):
        assert not persons("c.yaml", f"displayName: {v}\n"), v
        assert not persons("c.yaml", f"display_name: {v}\n"), v
    for v in ("PostgreSQL Server", "ÜberCache Service", "AWS Gateway"):
        assert not persons("c.yaml", f"name: {v}\n"), v
    out = {}
    pii._person_structured("Ångström Dashboard", "displayName", "app.displayName", out)
    assert not out


def test_name_word_tokeniser():
    assert pii._cap_word("Müller-Åberg x", 0, 14) == len("Müller-Åberg")
    assert pii._cap_word("O'Brien", 0, 7) == 7
    assert pii._cap_word("AWS", 0, 3) == -1
    assert pii._cap_word("PostgreSQL", 0, 10) == -1
    assert pii._cap_word("Anne-", 0, 5) == len("Anne")
    d = unicodedata.normalize("NFD", "Éloïse")
    assert pii._cap_word(d, 0, len(d)) == len(d)
    assert pii._struct_name("  Ludwig van Beethoven rest") == (2, 22)
