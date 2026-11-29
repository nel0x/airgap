"""Readable credentials that the rules used to keep: values bound to a credential name in comments and doc lines,
numeric passwords, setter arguments and passphrases in the password slot of a login pair. All values are invented."""
from __future__ import annotations

from airgap import io as aio, pipeline, profile, rules


def _tiers(rel: str, text: str) -> dict[str, tuple[str, set]]:
    """value -> (tier, evidence names) of the first candidate with exactly that value"""
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {fi.rel: fi}, profile.build([fi]))
    out: dict[str, tuple[str, set]] = {}
    for c in cands:
        out.setdefault(c.value, (c.tier, {r for r, _ in c.evidence}))
    return out


# ---- a value bound to a credential name in a comment or a doc line

def test_commented_credential_setting_is_masked():
    t = _tiers("conf/app.yml", "server:\n  port: 8080\n#  smtp_password: qvzkwt\n# relay_secret = wprxlm\n")
    assert t["qvzkwt"][0] == "S" and "text_credential_slot" in t["qvzkwt"][1]
    assert t["wprxlm"][0] == "S"


def test_documented_env_line_with_a_hint_name_is_masked():
    t = _tiers("docs/setup.md", "# Setup\n\nentry_phrase=Kwrtzvpl4\n")
    assert t["Kwrtzvpl4"][0] == "S"


def test_sql_identified_by_in_a_doc_is_masked():
    t = _tiers("docs/db.md", "Reset it:\n\nSQL> alter user app identified by Pqzvwlk container=all;\n")
    assert t["Pqzvwlk"][0] == "S"


def test_sentence_after_a_credential_word_keeps_its_words():
    t = _tiers("conf/app.yml", "# password: must be longer than ten characters\n# smtp_password = hunter\n")
    assert t["must"][0] == "N" and "prose_word" in t["must"][1]
    assert t["hunter"][0] == "N"           # a dictionary word in a comment stays a word


def test_value_the_repo_mentions_elsewhere_is_a_name():
    text = ("Start the database:\n\n"
            "ORACLE_SID=qzvdb\n\n"
            "$ docker run -d --name qzvdb --network=labnet oracle/db\n\n"
            "Later sessions:\n\n"
            "DB_INSTANCE=qzvdb\n")
    t = _tiers("docs/db.md", text)
    assert "text_credential_slot" not in t["qzvdb"][1]


# ---- numeric passwords

def test_six_digit_value_under_a_password_name_is_masked():
    t = _tiers("conf/app.yml", "db:\n  password: 470318\n  jdbcPassword: 58203914\n")
    assert t["470318"][0] == "S" and t["58203914"][0] == "S"


def test_numbers_under_other_credential_names_and_status_codes_are_kept():
    t = _tiers("conf/app.yml", "otp:\n  token: 470318\nerrors:\n  bad_password: 9182736455\n  pw_flags: 4096\n")
    assert t["470318"][0] == "N"
    assert t["9182736455"][0] == "N"
    assert "4096" not in t or t["4096"][0] == "N"


def test_repeated_digits_under_a_password_name_are_not_a_numeric_password():
    t = _tiers("conf/app.yml", "db:\n  password: 777777\n")
    assert "777777" not in t or t["777777"][0] != "S"


# ---- setter arguments

def test_only_argument_of_a_credential_setter_is_bound_to_it():
    text = ("class T {\n  void t() {\n"
            "    ds.setPassword(\"vkqzt\");\n"
            "    c.setAuthToken(\"3f9a2c71e8b04d56a1c2e3f4a5b6c7d8\");\n"
            "    cfg.setName(\"vkqzt9\");\n"
            "    kr.set_password(\"mailsvc\", key, pw);\n"
            "  }\n}\n")
    t = _tiers("test/src/T.java", text)
    assert t["vkqzt"][0] != "N" and "cred_ident" in t["vkqzt"][1]
    assert t["3f9a2c71e8b04d56a1c2e3f4a5b6c7d8"][0] == "S"
    assert "cred_ident" not in t["vkqzt9"][1]                  # setName binds nothing
    assert "mailsvc" not in t or "cred_ident" not in t["mailsvc"][1]   # first of several arguments


def test_placeholder_in_a_setter_stays_kept():
    t = _tiers("test/src/T.java", "class T {\n  void t() {\n    u.setPassword(\"password\");\n  }\n}\n")
    assert t["password"][0] == "N"


# ---- passphrases in the password slot of a login pair

def test_word_compound_in_the_password_slot_of_a_login_pair_is_masked():
    text = ("# Setup\n\n1. Open the dashboard.\n"
            "2. Sign in with `admin` / `window_carpet_lamp`.\n"
            "3. The staging login is `ops` / `river.stone.maple`, do not share it.\n")
    t = _tiers("docs/readme.md", text)
    assert t["window_carpet_lamp"][0] == "S"
    assert t["river.stone.maple"][0] == "S"


# ---- string arrays under a credential key in JSON text that no lexer parsed

def test_token_array_in_a_json_body_folded_over_yaml_lines_is_masked():
    text = ("http_interactions:\n- response:\n    body:\n      encoding: UTF-8\n"
            "      string: '{\"items\":[{\"id\":1234,\"label\":\"Car\n"
            "        one\",\"codes\":\"AB01,CD02\",\"tokens\":[\"9f1c2e7a4b6d8035\",\"0e4d7b2a91c3f658\"],"
            "\"state\":\"online\"}]}'\n")
    t = _tiers("spec/cassettes/vehicle.yml", text)
    assert t["9f1c2e7a4b6d8035"][0] == "S" and t["0e4d7b2a91c3f658"][0] == "S"


def test_word_array_under_a_credential_key_stays_kept():
    t = _tiers("docs/policy.md", 'Example:\n\n    "auth_modes":["basic","oauth"], "token_types":["access","refresh"]\n')
    for v in ("basic", "oauth", "access", "refresh"):
        assert v not in t or t[v][0] == "N", v
