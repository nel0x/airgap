"""Tests for candidates/__init__.py and candidates/cred.py (G1-G6, G9, G12). All values are invented."""
from __future__ import annotations

import re
import time

import pytest

from airgap import candidates as C
from airgap.candidates import cred
from airgap.model import Candidate, FileInfo, Token


def mk(text: str, rel: str = "src/app.py", fmt: str = "code", lang: str = "python", **kw) -> FileInfo:
    starts = [0] + [m.end() for m in re.finditer(r"\r\n|\r|\n", text)]
    if len(starts) > 1 and starts[-1] == len(text):
        starts.pop()
    return FileInfo(rel, text.encode("utf-8", "surrogateescape"), text, line_starts=starts, fmt=fmt, lang=lang,
                    **kw)


def gen(text: str, tokens: list[Token] | None = None, **kw) -> tuple[FileInfo, list[Candidate]]:
    fi = mk(text, **kw)
    toks = tokens if tokens is not None else C.fallback_tokens(fi)
    return fi, C.generate(fi, toks)


def span_of(text: str, value: str, nth: int = 0) -> tuple[int, int]:
    pos = -1
    for _ in range(nth + 1):
        pos = text.index(value, pos + 1)
    return pos, pos + len(value)


def get(cands, text: str, value: str, nth: int = 0) -> Candidate:
    s, e = span_of(text, value, nth)
    for c in cands:
        if (c.start, c.end) == (s, e):
            return c
    raise AssertionError(f"no candidate with exact span for {value!r}: {[c.value for c in cands]}")


def has(cands, text: str, value: str, gen_id: str | None = None, nth: int = 0) -> Candidate:
    c = get(cands, text, value, nth)
    if gen_id is not None:
        assert gen_id in c.generators, (value, c.generators)
    return c


def lit_tokens(text: str, ident_for: dict[str, str] | None = None) -> list[Token]:
    """Tiny local lexer: every double/single quoted run on a line is a string_literal token."""
    out = []
    for m in re.finditer(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'", text):
        g = 1 if m.group(1) is not None else 2
        s, e = m.span(g)
        if e > s:
            ident = (ident_for or {}).get(m.group(g), "")
            out.append(Token(s, e, "string_literal", identifier=ident, quote=m.group(0)[0]))
    return out


# ================================================================================ contract

def test_spans_are_single_line_exact_and_sorted():
    text = 'a = "Zq8vNz2LkT0w"\nb = "line two value"\r\nc = "kT0wq8vNz2Lw"\n'
    fi, cands = gen(text)
    assert cands == sorted(cands, key=lambda c: (c.start, c.end))
    for c in cands:
        assert c.value == text[c.start:c.end]
        assert "\n" not in c.value and "\r" not in c.value
        assert c.id == -1
        assert c.line_text == fi.line_text(c.line)
        assert c.col == c.start - fi.line_starts[c.line - 1] + 1


def test_identical_spans_are_merged_with_union_of_generators():
    text = 'db_password = "Rk4!vQ9zLm2#"\n'
    _, cands = gen(text)
    c = has(cands, text, "Rk4!vQ9zLm2#")
    assert {"G1", "G3", "G5"} <= c.generators
    assert c.kind == "credential"
    assert len([x for x in cands if (x.start, x.end) == (c.start, c.end)]) == 1


def test_identifier_is_normalised_and_token_context_copied():
    text = 'this.apiKey = "vW3xK9qLm2Zp7RtY"\n'
    toks = [Token(text.index("vW3"), text.index("vW3") + 16, "string_literal", identifier="this.apiKey",
                  key_path="cfg.apiKey", quote='"')]
    _, cands = gen(text, toks, rel="x.js", lang="js")
    c = has(cands, text, "vW3xK9qLm2Zp7RtY", "G1")
    assert c.identifier == "api_key"
    assert c.key_path == "cfg.apiKey"
    assert c.quote == '"'
    assert c.syntax_role == "string_literal"
    assert c.line == 1 and c.col == text.index("vW3") + 1


def test_overlapping_spans_stay_separate():
    text = 'u = "postgres://app:Hq7Lm2Zx@db.example.org/main"\n'
    _, cands = gen(text)
    whole = has(cands, text, "postgres://app:Hq7Lm2Zx@db.example.org/main", "G1")
    pw = has(cands, text, "Hq7Lm2Zx", "G4")
    assert whole is not pw
    assert pw.syntax_role == "url_part" and pw.quote == '"'


def test_span_crossing_a_token_boundary_is_clipped():
    text = 'x = "abc" + rest\n'
    s = text.index("abc")
    fi = mk(text)
    idx = C.TokIndex([Token(s, s + 3, "string_literal", quote='"')])
    raw = [Candidate(fi.rel, s, len(text) - 1, "", "generic", {"G5"}, "")]
    out = C.finalize(fi, raw, idx)
    assert [(c.start, c.end) for c in out] == [(s, s + 3)]


def test_newline_inside_a_proposed_span_is_cut():
    text = "k = Vq8Lm2Zx9T\nnext line\n"
    fi = mk(text, fmt="env")
    raw = [Candidate(fi.rel, 4, 20, "", "generic", {"G5"}, "")]
    out = C.finalize(fi, raw, C.TokIndex([]))
    assert [(c.start, c.end) for c in out] == [(4, 14)]


def test_missing_or_failing_submodule_contributes_nothing(monkeypatch):
    class Boom:
        @staticmethod
        def generate(fi, tokens):
            raise RuntimeError("secret value must not leak")
    monkeypatch.setitem(C._MODS, "net", Boom)
    monkeypatch.setitem(C._MODS, "pii", None)
    text = 'token = "Pz8Kq2Lm9Vx4"\n'
    _, cands = gen(text)
    has(cands, text, "Pz8Kq2Lm9Vx4", "G1")


def test_tuple_results_of_submodules_are_accepted(monkeypatch):
    class Fake:
        @staticmethod
        def generate(fi, tokens):
            s = fi.text.index("10.4.4.20")
            return [(s, s + 9, "ip")]
    monkeypatch.setitem(C._MODS, "net", Fake)
    text = "server 10.4.4.20\n"
    _, cands = gen(text, fmt="conf")
    assert has(cands, text, "10.4.4.20").kind == "ip"


def test_binary_and_empty_files_give_nothing():
    assert C.generate(mk(""), []) == []
    fi = mk('a = "Pz8Kq2Lm9Vx4"\n')
    fi.binary = True
    assert C.generate(fi, []) == []


# ================================================================================ G1 lexer literals

def test_g1_every_literal_from_four_chars():
    text = 'a = "abcd"\nb = "abc"\nc = \'Wq-3 more words\'\n'
    _, cands = gen(text)
    has(cands, text, "abcd", "G1")
    has(cands, text, "Wq-3 more words", "G1")
    assert all(c.value != "abc" for c in cands)


def test_g1_config_values_env_and_yaml():
    text = "DOOR_CODE=q8vNz2LkT0\nmode: fast-lane-7\n"
    _, cands = gen(text, rel=".env", fmt="env")
    has(cands, text, "q8vNz2LkT0", "G1")
    text2 = "service:\n  vendor_blob: Xr7mQ2pLs9\n"
    _, c2 = gen(text2, rel="c.yaml", fmt="yaml")
    has(c2, text2, "Xr7mQ2pLs9", "G1")


def test_g1_multiline_literal_pieces_keep_group():
    text = 'k = """\nLm4Qz9xT2v\nRt5Wy8uP1n\n"""\n'
    s1, e1 = span_of(text, "Lm4Qz9xT2v")
    s2, e2 = span_of(text, "Rt5Wy8uP1n")
    toks = [Token(s1, e1, "string_literal", identifier="k", quote='"""', group="ml1"),
            Token(s2, e2, "string_literal", identifier="k", quote='"""', group="ml1")]
    _, cands = gen(text, toks)
    assert has(cands, text, "Lm4Qz9xT2v", "G1").group == "ml1"
    assert has(cands, text, "Rt5Wy8uP1n", "G1").group == "ml1"


def test_g1_embedded_pairs_in_prose_and_list_items():
    text = "Ctrl=mode:1\nmagic_word=4ab07c2d9e1f30a5\n"
    _, cands = gen(text, rel="vectors.txt", fmt="text")
    has(cands, text, "4ab07c2d9e1f30a5", "G1")
    text2 = "Cookie:\n  - cache_buster=y%0JbWq7Lm2.Zx9Tq;\n"
    _, c2 = gen(text2, [], rel="t.yml", fmt="yaml")
    has(c2, text2, "y%0JbWq7Lm2.Zx9Tq", "G1")
    text3 = "    { cmd => [qw{tool -opt sesame:aBd64DE7D43AE0BD6ddC9f45}] },\n"
    _, c3 = gen(text3, [], rel="t.t", fmt="code", lang="perl")
    has(c3, text3, "aBd64DE7D43AE0BD6ddC9f45")


# ================================================================================ G2 known token formats

@pytest.mark.parametrize("value", [
    "AKIAQ7ZK3M2XWB4N5PLR",
    "ghp_" + "Zq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6Ij",
    "sk_live_" + "4fG7hJ2kL9mN3pQ5rS8tV1wX",
    "glpat-" + "Xr7mQ2pLs9Ab3Cd4Ef5G",
    "xoxb-" + "1234567890-Zq8vNz2LkT0w",
    "AIza" + "SyQ7ZK3M2XWB4N5PLRq8vNz2LkT0wXr7mQ2",
    "npm_" + "Zq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6Ij",
    "hf_" + "Zq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6",
    "sk-proj-" + "Zq8vNz2LkT0wXr7mQ2pLs9Ab3",
    "v4.public." + "eyJkYXRhIjoiZm9vIn0Zq8vNz2LkT0wXr7m",
    "k3.secret." + "Zq8vNz2LkT0wXr7mQ2",
])
def test_g2_vendor_formats_exact_span(value):
    text = f"# rotated\nvalue = {value} ; trailing\n"
    _, cands = gen(text, [], rel="notes.cfg", fmt="conf")
    c = has(cands, text, value, "G2")
    assert c.kind == "token"


def test_g2_jwt_and_jwt_shape_with_altered_prefix():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4eXoifQ.Zq8vNz2LkT0wXr7mQ2pLs9"
    alt = "abJhbGciOiJIUzI1NiJ9.qqJzdWIiOiJ4eXoifQ.Zq8vNz2LkT0wXr7mQ2pLs9"
    text = f"Authorization header {jwt}\nother {alt}\n"
    _, cands = gen(text, [], rel="app.log", fmt="log")
    has(cands, text, jwt, "G2")
    has(cands, text, alt, "G2")


def test_g2_versioned_shape_variant_and_altered_vendor_prefix():
    v = "g2.raster-ot.TOGBdKMDqC4GJZbzo1atCt"
    p = "zzk_live_" + "4fG7hJ2kL9mN3pQ5rS8t"
    text = f"blob {v}\nkey {p}\n"
    _, cands = gen(text, [], rel="n.txt", fmt="conf")
    has(cands, text, v, "G2")
    has(cands, text, p, "G2")


def test_g2_runs_in_restricted_files_and_slack_webhook_path():
    path = "T0AAAAAAA/B0BBBBBBB/Zq8vNz2LkT0wXr7mQ2pLs9"
    text = "x" * 30 + f' "https://hooks.slack.com/services/{path}"\n'
    fi = mk(text, rel="big.min.js", restricted=True)
    cands = C.generate(fi, [])
    c = has(cands, text, path, "G2")
    assert all(g in ("G2", "G5", "G12") for x in cands for g in x.generators)
    assert c.kind == "token"


# ================================================================================ G3 keyword assignments

def test_g3_kwargs_struct_fields_and_map_literals():
    text = ('conn = connect(host="h", password="Tq3-vL9xPq")\n'
            'cfg := Config{Secret: "mN7zQ2wLx8"}\n'
            'm = {"passphrase": "Hj5kL8mN2q", "user": "bob"}\n')
    _, cands = gen(text, lit_tokens(text))
    for v in ("Tq3-vL9xPq", "mN7zQ2wLx8", "Hj5kL8mN2q"):
        c = has(cands, text, v, "G3")
        assert c.kind == "credential"


def test_g3_http_headers_cli_flags_query_and_connection_strings():
    text = ("X-Api-Key: Zk4mQ7pLx2Wv9\n"
            "curl --password=Rp8sT2vXq3 https://h.example.org\n"
            "GET /v1/items?id=4&access_token=Lm3Qz8xT5vW2&page=2\n"
            "Server=db1;Database=app;Password=Wq9!eR4tY7;\n"
            "mysql -u root -pVb6Nm3Kq8z mydb\n")
    _, cands = gen(text, [], rel="notes.http", fmt="http")
    has(cands, text, "Zk4mQ7pLx2Wv9", "G3")
    assert has(cands, text, "Rp8sT2vXq3", "G3").syntax_role == "cli_arg"
    has(cands, text, "Lm3Qz8xT5vW2", "G3")
    has(cands, text, "Wq9!eR4tY7", "G3")
    has(cands, text, "Vb6Nm3Kq8z", "G3")


def test_g3_authorization_bearer_and_cookie_values():
    text = ("Authorization: Bearer Zq8vNz2LkT0wXr7m\n"
            "Cookie: theme=dark; sessionid=Hx7pQ2mvLs9Ab3; Path=/\n")
    _, cands = gen(text, [], rel="req.http", fmt="http")
    has(cands, text, "Zq8vNz2LkT0wXr7m", "G3")
    has(cands, text, "Hx7pQ2mvLs9Ab3", "G3")
    assert all(c.value != "Bearer" for c in cands)


def test_g3_xml_elements_dotnet_attrs_and_sql():
    text = ('<password>Qw7eR4tY2u</password>\n'
            '<add key="SmtpPassword" value="Zx8cV5bN3m"/>\n'
            "ALTER USER app IDENTIFIED BY Lp4kJ7hG2f;\n")
    _, cands = gen(text, [], rel="web.config", fmt="xml")
    has(cands, text, "Qw7eR4tY2u", "G3")
    has(cands, text, "Zx8cV5bN3m", "G3")
    has(cands, text, "Lp4kJ7hG2f", "G3")


def test_g3_spring_sale_border_case_is_proposed():
    """3.6: credential keyword with a harmless campaign name - generators propose, rules judge."""
    text = 'password = "spring-sale"\n'
    _, cands = gen(text)
    c = has(cands, text, "spring-sale", "G3")
    assert "G1" in c.generators


def test_g3_ignores_identifier_values_in_code_but_not_in_comments():
    text = ("password = getPassword()\n"
            "token = self.token_store\n"
            "# password=vbuufmtlq\n")
    _, cands = gen(text)
    assert not any(c.value in ("getPassword", "self.token_store") for c in cands)
    has(cands, text, "vbuufmtlq", "G3")


def test_g3_bare_word_value_used_once_is_proposed_as_identifier():
    text = "def f():\n    reportStorePassword = ugKwnatbzx\n    return reportStorePassword\n"
    _, cands = gen(text)
    c = has(cands, text, "ugKwnatbzx", "G3")
    assert c.syntax_role == "identifier"


# ================================================================================ G4 URL credentials

def test_g4_password_with_at_sign_and_empty_user():
    text = ('DSN = "postgres://app:Xk92!v@Qp@10.12.0.4/main"\n'
            'R = "redis://:Mz7Qp2Lx@cache.internal:6379/0"\n')
    _, cands = gen(text)
    c = has(cands, text, "Xk92!v@Qp", "G4")
    assert c.kind == "url_cred" and c.syntax_role == "url_part"
    has(cands, text, "Mz7Qp2Lx", "G4")
    assert all(c.value not in ("app", "postgres") for c in cands if "G4" in c.generators)


def test_g4_curl_netrc_pgpass_git_remote_and_go_dsn():
    text = "curl -u deploy:Hq4Lm8Zx2 https://api.example.org\n"
    _, cands = gen(text, [], rel="run.sh", fmt="shell")
    has(cands, text, "Hq4Lm8Zx2", "G4")
    netrc = "machine git.example.org login ci password Rb7Tz3Kq9\n"
    _, c2 = gen(netrc, [], rel=".netrc", fmt="text")
    has(c2, netrc, "Rb7Tz3Kq9", "G4")
    pg = "db.example.org:5432:appdb:svc:Wn5Xq8Lp2\n"
    _, c3 = gen(pg, [], rel=".pgpass", fmt="text")
    has(c3, pg, "Wn5Xq8Lp2", "G4")
    remote = '\turl = https://Zq8vNz2LkT0wXr7m9@git.example.org/team/repo.git\n'
    _, c4 = gen(remote, [], rel=".git/config", fmt="ini")
    has(c4, remote, "Zq8vNz2LkT0wXr7m9", "G4")
    dsn = 'db, _ := sql.Open("mysql", "svc:Pk3Lm7Qz@tcp(10.0.0.5:3306)/app")\n'
    _, c5 = gen(dsn, rel="main.go", lang="go")
    has(c5, dsn, "Pk3Lm7Qz", "G4")


# ================================================================================ G5 context-free shape

def test_g5_rename_and_camouflage_under_harmless_names():
    text = ('door_code = "q8vNz2LkT0"\n'
            'asset_rev = "AKIBNZZHTJBK7EHIYUTW"\n'
            'build_id = "Rk2wq9TmuHCaXbV7LLd3PJyzOi=="\n')
    _, cands = gen(text)
    for v in ("q8vNz2LkT0", "AKIBNZZHTJBK7EHIYUTW", "Rk2wq9TmuHCaXbV7LLd3PJyzOi=="):
        assert "G5" in has(cands, text, v, "G1").generators


def test_g5_raw_text_outside_tokens():
    text = "vendor_blob 7f3a9c2e1b4d8f6a0c5e7b9d\nplain words here only\n"
    _, cands = gen(text, [], rel="notes.conf", fmt="conf")
    has(cands, text, "7f3a9c2e1b4d8f6a0c5e7b9d", "G5")
    assert all(c.value != "words" for c in cands)


def test_g5_random_lowercase_words_and_mixed_words_in_comments():
    text = "// fallback: vqnzrtkwpd\n// temp creds hrgwfuov7 here\n"
    _, cands = gen(text, rel="a.go", lang="go")
    has(cands, text, "vqnzrtkwpd", "G5")
    has(cands, text, "hrgwfuov7")


def test_g5_never_proposes_code_identifiers_outside_literals():
    text = "result = computeChecksum2Value(sha256_digest_v2, buffer8Size)\n"
    _, cands = gen(text, [])
    assert all(c.value not in ("computeChecksum2Value", "sha256_digest_v2", "buffer8Size") for c in cands)


def test_g5_windowed_on_huge_minified_line_is_fast_and_capped():
    chunk = "a.b(c,d);var e=function(f){return f+1};"
    line = chunk * 18000 + 'x="Zq8vNz2LkT0wXr7mQ2pL"' + chunk * 100
    assert len(line) > 700_000
    fi = mk(line + "\n", rel="dist/app.min.js", restricted=True, minified=True)
    t0 = time.monotonic()
    cands = C.generate(fi, [])
    assert time.monotonic() - t0 < 5.0
    has(cands, line, "Zq8vNz2LkT0wXr7mQ2pL", "G5")
    assert len(cands) < 100
    assert all(len(c.line_text) <= 2 * C._LINE_WINDOW + 40 for c in cands)


def test_g5_windowed_run_across_a_window_border_is_not_cut():
    secret = "Zq8vNz2LkT0wXr7mQ2pLs9Ab"
    pad = "a=b; " * ((cred._WINDOW - 10) // 5)
    text = pad + " " * (cred._WINDOW - 10 - len(pad)) + f' "{secret}"\n'
    assert text.index(secret) < cred._WINDOW < text.index(secret) + len(secret)
    fi = mk(text, rel="big.json", fmt="json", restricted=True)
    has(C.generate(fi, []), text, secret, "G5")


# ================================================================================ G6 prose and comments

def test_g6_comment_prose_in_several_languages():
    text = ("# Demo-Login ist noch Hx7pQ2mv\n"
            "// the old unlock code was wqz917bmr480\n"
            "# TODO remove before release, staging login is mfqhzvtkb\n"
            "# пароль: Zr5Tq8Lm\n"
            "# le mot de passe est Pf3Kd9Wq\n")
    _, cands = gen(text, rel="x.sh", fmt="shell")
    for v in ("Hx7pQ2mv", "wqz917bmr480", "mfqhzvtkb", "Zr5Tq8Lm", "Pf3Kd9Wq"):
        c = has(cands, text, v, "G6")
        assert c.syntax_role == "comment"
    assert all(c.value.lower() not in ("demo-login", "the", "still", "release") for c in cands)


def test_g6_trailing_punctuation_and_arrow_marker():
    text = ("# demo box login still 972532391659995|7.0vvtFKXLMtUro, rotate it\n"
            "# temp until the vault migration lands -> jefifbyxjxij\n"
            "# the password is Fwqkkrnm!\n")
    _, cands = gen(text, rel="x.py")
    has(cands, text, "972532391659995|7.0vvtFKXLMtUro", "G6")
    has(cands, text, "jefifbyxjxij", "G6")
    has(cands, text, "Fwqkkrnm!", "G6")


def test_g6_backticks_quotes_and_user_pass_pairs_in_markdown():
    text = ("Use the shared login `svc_ro` / `Qm4Lx8Tz2` for staging.\n"
            'The token is "Wv3Kp9Lm2Qx" for now.\n'
            "creds: admin:Rt6Yh2Kp9\n")
    _, cands = gen(text, rel="README.md", fmt="markdown")
    has(cands, text, "Qm4Lx8Tz2", "G6")
    has(cands, text, "Wv3Kp9Lm2Qx", "G6")
    has(cands, text, "Rt6Yh2Kp9", "G6")


def test_g6_no_signal_no_window_candidates():
    text = "# This module renders the sidebar quickly\n"
    _, cands = gen(text)
    assert not any("G6" in c.generators for c in cands)


# ================================================================================ G9 positional arguments

def test_g9_positional_password_border_case():
    text = 'conn = open_conn("db", 5432, "svc", "Summer2024!")\n'
    _, cands = gen(text, lit_tokens(text))
    c = has(cands, text, "Summer2024!", "G9")
    assert c.kind == "credential" and c.identifier == "open_conn"


def test_g9_host_anchor_and_more_shapes():
    text = ('client.login("mail.example.org", "ops", "Kz7!pQ2wLx")\n'
            'db.connect("10.1.2.3:5432", "Wn4Rt8Yp")\n'
            'auth("svc_export", "Lm5Np8Qr")\n')
    _, cands = gen(text, lit_tokens(text))
    has(cands, text, "Kz7!pQ2wLx", "G9")
    has(cands, text, "Wn4Rt8Yp", "G9")
    has(cands, text, "Lm5Np8Qr", "G9")
    assert not any("G9" in c.generators and c.value == "mail.example.org" for c in cands)


def test_g9_needs_two_string_arguments():
    text = 'print("Lm5Np8Qr")\nf(x, "Lm5Np8Qz")\n'
    _, cands = gen(text, lit_tokens(text))
    assert not any("G9" in c.generators for c in cands)


# ================================================================================ G12 PEM

BODY = ["MIIEowIBAAKCAQEAq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr",
        "Zq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0QrSt1Uv2Wx3Yz4Ab5C",
        "Xr7mQ2pLs9Ab3Cd4=="]


def test_g12_multiline_pem_in_go_raw_string():
    text = ("const key = `-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(BODY) +
            "\n-----END RSA PRIVATE KEY-----`\n")
    _, cands = gen(text, [], rel="k.go", lang="go")
    groups = set()
    for b in BODY:
        c = has(cands, text, b, "G12")
        assert c.kind == "private_key"
        groups.add(c.group)
    assert len(groups) == 1 and groups != {""}
    assert not any("G12" in c.generators and ("BEGIN" in c.value or "END" in c.value) for c in cands)


def test_g12_single_line_pem_with_escapes_in_json():
    text = ('{"private_key": "-----BEGIN PRIVATE KEY-----\\n' + "\\n".join(BODY) +
            '\\n-----END PRIVATE KEY-----\\n"}\n')
    _, cands = gen(text, rel="sa.json", fmt="json")
    groups = {has(cands, text, b, "G12").group for b in BODY}
    assert len(groups) == 1


def test_g12_code_concatenated_lines_encrypted_header_and_putty():
    text = ('k = "-----BEGIN ENCRYPTED PRIVATE KEY-----\\n" +\n' +
            "".join(f'    "{b}\\n" +\n' for b in BODY) + '    "-----END ENCRYPTED PRIVATE KEY-----"\n')
    _, cands = gen(text, rel="k.js", lang="js")
    for b in BODY:
        has(cands, text, b, "G12")
    ppk = ("PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 1\nAAAAC3NzaC1lZDI1NTE5\n"
           "Private-Lines: 1\nAAAAIQCq8vNz2LkT0wXr7mQ2pLs9Ab3\nPrivate-MAC: 9f3ac2b1d4e5f60718293a4b5c6d7e8f\n")
    _, c2 = gen(ppk, [], rel="id.ppk", fmt="text")
    has(c2, ppk, "AAAAIQCq8vNz2LkT0wXr7mQ2pLs9Ab3", "G12")
    # the MAC is a checksum over the file, not key material
    assert not any("G12" in c.generators and c.value == "9f3ac2b1d4e5f60718293a4b5c6d7e8f" for c in c2)
    assert not any("G12" in c.generators and c.value == "AAAAC3NzaC1lZDI1NTE5" for c in c2)


def test_g12_public_keys_and_certificates_are_not_g12():
    text = "-----BEGIN CERTIFICATE-----\n" + BODY[0] + "\n-----END CERTIFICATE-----\n"
    _, cands = gen(text, [], rel="c.pem", fmt="text")
    assert not any("G12" in c.generators for c in cands)


# ================================================================================ restricted, scan_plain

def test_restricted_runs_only_g2_g5_g12():
    text = ('password = "Rk4!vQ9zLm2#"\n# old login was Hx7pQ2mv\n'
            "-----BEGIN EC PRIVATE KEY-----\n" + BODY[0] + "\n-----END EC PRIVATE KEY-----\n")
    fi = mk(text, restricted=True)
    cands = C.generate(fi, lit_tokens(text))
    gens = set().union(*(c.generators for c in cands))
    assert gens <= {"G2", "G5", "G12"}
    has(cands, text, BODY[0], "G12")


def test_scan_plain_finds_formats_assignments_and_user_pass():
    t1 = "svc_export:tin-hull84"
    assert any(k == "credential" and t1[s:e] == "tin-hull84" for s, e, k in cred.scan_plain(t1))
    t2 = "token=Zq8vNz2LkT0w and ghp_" + "Zq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6Ij"
    kinds = {(t2[s:e], k) for s, e, k in cred.scan_plain(t2)}
    assert ("Zq8vNz2LkT0w", "credential") in kinds
    assert any(k == "token" and v.startswith("ghp_") for v, k in kinds)
    t3 = "postgres://u:Pw8Lm2Qz@h.example.org/db"
    assert ("Pw8Lm2Qz", "url_cred") in {(t3[s:e], k) for s, e, k in cred.scan_plain(t3)}
    assert cred.scan_plain("") == []


def test_credential_stem_levels():
    assert cred.credential_stem("DB_PASSWORD") == 2
    assert cred.credential_stem("apiKey") >= 1
    assert cred.credential_stem("x-auth-token") == 2
    assert cred.credential_stem("author_name") == 0
    assert cred.credential_stem("asset_rev") == 0
    assert cred.credential_stem("_STORE_PW_A") == 2


def test_watchdog_stops_a_generator_cooperatively():
    w = C.Watch(0.0)
    time.sleep(0.001)
    assert all(w.ok() or True for _ in range(40))
    assert not w.ok()
