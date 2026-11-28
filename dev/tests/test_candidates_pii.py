"""G11 PII candidates: invented positives and negatives with exact spans."""
from airgap.candidates import pii
from airgap.model import FileInfo, Token


def spans(text):
    return [(text[s:e], k) for s, e, k in pii.scan_plain(text)]


def of_kind(text, kind):
    return [v for v, k in spans(text) if k == kind]


def make_fi(text, rel="people.csv"):
    starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
    return FileInfo(rel=rel, raw=text.encode(), text=text, line_starts=starts)


# ---- e-mail
def test_email_plain():
    assert of_kind("write to rita.hahn@orbit-nova.de, please", "email") == ["rita.hahn@orbit-nova.de"]


def test_email_role_and_personal_both_candidates():
    assert of_kind("info@firma.de and r.hahn@firma.de", "email") == ["info@firma.de", "r.hahn@firma.de"]


def test_email_obfuscated_whole_expression():
    t = "contact: rita.hahn [at] orbit [dot] de."
    assert of_kind(t, "email") == ["rita.hahn [at] orbit [dot] de"]
    assert of_kind("mail max(at)example(dot)org now", "email") == ["max(at)example(dot)org"]
    assert of_kind("rita [dot] hahn@orbit.de", "email") == ["rita [dot] hahn@orbit.de"]


def test_email_negatives():
    assert of_kind("icon@2x.png and pkg@1.2.3 and @scope/name and user@localhost", "email") == []
    assert of_kind("https://svc:Pa55w0rd@host.example.com/x", "email") == []
    assert of_kind("meet at noon, see you at home", "email") == []


# ---- phone
def test_phone_layouts():
    assert of_kind("tel +49 151 2345678 end", "phone") == ["+49 151 2345678"]
    assert of_kind("tel 089 1234567.", "phone") == ["089 1234567"]
    assert of_kind("call (555) 123-4567 now", "phone") == ["(555) 123-4567"]
    assert of_kind("fon +44 (0) 20 7946 0958", "phone") == ["+44 (0) 20 7946 0958"]
    assert of_kind("0151/23456789", "phone") == ["0151/23456789"]


def test_phone_fictional_range_still_candidate():
    assert of_kind("+1 555 010 1234 and 555-010-1234", "phone") == ["+1 555 010 1234", "555-010-1234"]


def test_phone_negatives():
    assert of_kind("date 01.02.2024 and 2024-04-01 and v1.2.3 and 10.0.0.1 and 1234567", "phone") == []


# ---- IBAN
def test_iban_checksum():
    assert of_kind("IBAN DE89 3704 0044 0532 0130 00 ok", "iban") == ["DE89 3704 0044 0532 0130 00"]
    assert of_kind("acct GB82WEST12345698765432;", "iban") == ["GB82WEST12345698765432"]
    assert of_kind("NL91ABNA0417164300", "iban") == ["NL91ABNA0417164300"]


def test_iban_negatives():
    # unknown country code / wrong length are rejected; a bad checksum alone is not (see test_iban_shape.py)
    assert of_kind("XX00ABCDEFGHIJKLMNOP and DE8937040044053201300", "iban") == []
    assert pii.iban_valid("DE89370400440532013000") and not pii.iban_valid("DE89370400440532013001")


# ---- cards
def test_cards_luhn():
    assert of_kind("4111 1111 1111 1111", "generic") == ["4111 1111 1111 1111"]
    assert of_kind("pan=5555555555554444;", "generic") == ["5555555555554444"]
    assert of_kind("amex 378282246310005 x", "generic") == ["378282246310005"]


def test_card_negatives():
    assert of_kind("4111111111111112 and 1700000000000 and 0000000000000000", "generic") == []


# ---- addresses
def test_address_german():
    assert of_kind("Rita Hahn, Lindenweg 4, 81669 München", "address") == ["Lindenweg 4, 81669 München"]
    assert of_kind("Hauptstraße 12a, 10115 Berlin", "address") == ["Hauptstraße 12a, 10115 Berlin"]


def test_address_english_french_spanish():
    assert of_kind("221 Baker Street, London NW1 6XE", "address") == ["221 Baker Street, London NW1 6XE"]
    assert of_kind("12 rue de la Paix, 75002 Paris", "address") == ["12 rue de la Paix, 75002 Paris"]
    assert of_kind("Calle Mayor 5, 28013 Madrid", "address") == ["Calle Mayor 5, 28013 Madrid"]


def test_address_negatives():
    assert of_kind("version 4, 81669 items processed in München", "address") == []
    assert of_kind("see weg 4 and 12345 pending", "address") == []


# ---- persons
def test_person_in_prose():
    assert of_kind("Rita Hahn, Lindenweg 4, 81669 München", "person") == ["Rita Hahn"]
    assert of_kind("ping Anna Meier about it", "person") == ["Anna Meier"]
    assert of_kind("Hahn, Rita is on call", "person") == ["Hahn, Rita"]


def test_person_negatives():
    assert of_kind("Release Notes and Open Issues and Build Server", "person") == []
    assert of_kind("the quick brown fox", "person") == []


def test_person_structured_keys():
    text = "owner: Berta Quellenwald\nauthor = 'Tomas Wuerfel <t@x.de>'\nfirst_name: Siglinde\ntitle: Release Manager\n"
    fi = make_fi(text)
    toks = []
    for key, role in (("owner", "config_value"), ("author", "string_literal"), ("first_name", "config_value"),
                      ("title", "config_value")):
        i = text.index(key)
        j = text.index("\n", i)
        a = text.index(" ", i + len(key)) + 1
        a += 1 if text[a] in "='" else 0
        a = a + 1 if text[a] in " '" else a
        toks.append(Token(a, j - (1 if text[j - 1] == "'" else 0), role, identifier=key))
    got = {c.value: c for c in pii.generate(fi, toks) if c.kind == "person"}
    assert set(got) >= {"Berta Quellenwald", "Tomas Wuerfel", "Siglinde"}
    assert "Release Manager" not in got
    c = got["Berta Quellenwald"]
    assert c.generators == {"G11"} and c.identifier == "owner" and c.syntax_role == "config_value"


def test_generate_email_obfuscated_in_comment():
    text = "# ask rita [dot] hahn [at] orbit [dot] de for access\n"
    fi = make_fi(text, "a.py")
    cands = pii.generate(fi, [Token(2, len(text) - 1, "comment")])
    assert [(c.value, c.kind, c.syntax_role, c.line, c.col) for c in cands] == \
        [("rita [dot] hahn [at] orbit [dot] de", "email", "comment", 1, 7)]
