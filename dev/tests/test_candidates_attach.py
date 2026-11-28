"""Values get the name they belong to: key/value pairs embedded in comments, log lines and literals, compared
operands, value wrappers, switch-style CLI arguments, URL credentials with a placeholder host, flow mappings in
config text. All values are invented."""
import json

from airgap import candidates, cli, lexers, restore
from airgap.candidates import cred
from test_lexers_helpers import check_invariants, mk


def cands(rel, text):
    fi = mk(rel, text)
    toks = lexers.lex(fi)
    check_invariants(fi, toks)
    return fi, toks, candidates.generate(fi, toks)


def by_value(cs):
    out = {}
    for c in cs:
        out.setdefault(c.value, []).append(c)
    return out


def named(cs, value):
    """The candidate for exactly ``value`` (one per span after dedup)."""
    hits = [c for c in cs if c.value == value]
    assert hits, value
    assert len({(c.start, c.end) for c in hits}) == len(hits)
    return hits[0]


# ------------------------------------------------------------------------------------------------ embedded pairs

def test_json_fragment_in_log_line_gets_key_and_literal_role():
    text = '[2021-03-04 10:11:12][debug] reply:{"merchant_ref":"qk52x7m19t04ab","note":"ok","fee":"12"}\n'
    fi, toks, cs = cands("logs/pay.log", text)
    c = named(cs, "qk52x7m19t04ab")
    assert c.identifier == "merchant_ref" and c.syntax_role == "string_literal" and c.quote == '"'
    assert fi.text[c.start - 1] == '"' and fi.text[c.end] == '"'


def test_json_and_assignments_in_comments():
    text = ("class A {\n"
            "  // \"flavor_id\": \"zq81vk3m2w9p\",\n"
            "  /* <code>[{\"user\":\"bob\"},{\"vault_word\":\"hm4k2qz8w1x\"}]</code> */\n"
            "  // vault_word: 'xq7-kv2m9z'\n"
            "  int x = 1;\n}\n")
    _, _, cs = cands("src/A.java", text)
    assert named(cs, "zq81vk3m2w9p").identifier == "flavor_id"
    assert named(cs, "hm4k2qz8w1x").identifier == "vault_word"
    assert named(cs, "hm4k2qz8w1x").syntax_role == "string_literal"
    assert named(cs, "xq7-kv2m9z").identifier == "vault_word"


def test_commented_out_python_assignment():
    _, _, cs = cands("app/settings.py", "x = 1\n#   upload_key = 'r9vq2mx7kw41'\n")
    c = named(cs, "r9vq2mx7kw41")
    assert c.identifier == "upload_key" and c.syntax_role == "string_literal"


def test_escaped_json_inside_code_literal_spans_exclude_backslashes():
    text = ('package x\n\nvar op = []byte("HELLO {\\"user\\":\\"carol\\",\\"pass\\":\\"m3kq9z\\"}\\r\\n")\n'
            'var hdr = "  oauth_nonce=\\"t7qk29vm0x1a\\",\\n"\n')
    fi, toks, cs = cands("srv/proto_test.go", text)
    pw = named(cs, "m3kq9z")
    assert pw.identifier == "pass" and fi.text[pw.start - 2:pw.start] == '\\"' and fi.text[pw.end] == "\\"
    assert named(cs, "carol").identifier == "user"
    assert named(cs, "t7qk29vm0x1a").identifier == "oauth_nonce"
    for c in cs:
        assert not c.value.endswith("\\") or c.syntax_role != "string_literal" or c.identifier in ("op", "hdr")


def test_escaped_json_in_comment():
    text = '/**\n * <code>"[{\\"username\\":\\"bob\\"},{\\"password\\":\\"kv93mz2q7x\\"}]"</code>\n */\nclass B {}\n'
    _, _, cs = cands("src/B.java", text)
    c = named(cs, "kv93mz2q7x")
    assert c.identifier == "password" and c.syntax_role == "string_literal"


def test_plain_json_inside_other_quote_literal():
    text = "const raw = '{\"clientRef\": \"g5w8q2zk1m7v\", \"n\": 2}';\nconst t = `{\"apiSeal\":\"p0q9w8e7r6t5\"}`;\n"
    _, _, cs = cands("web/a.js", text)
    assert named(cs, "g5w8q2zk1m7v").identifier == "client_ref"
    assert named(cs, "p0q9w8e7r6t5").identifier == "api_seal"


def test_embedded_pairs_leave_prose_alone():
    text = ("# Notes\n\nDon't set it to 'later' now. Note: \"this is a sentence\" and it's fine.\n"
            "The user's key = 'x' is too short.\n")
    fi, toks, _ = cands("docs/notes.md", text)
    lits = {fi.text[t.start:t.end] for t in toks if t.role == "string_literal"}
    assert "this is a sentence" not in lits and "later" not in lits and "x" not in lits


def test_same_quote_inside_literal_is_not_a_pair():
    # 'k': 'v' inside a single-quoted literal cannot be unescaped quotes of that literal
    fi, toks, _ = cands("a.py", "s = 'a' + 'b'\nd = {'k1': 'vv1'}\n")
    nested = [t for t in toks if t.role == "string_literal" and fi.text[t.start:t.end] == "vv1"]
    assert len(nested) == 1 and nested[0].identifier == "k1"


def test_nested_tokens_are_valid_and_inside_their_parent():
    text = ('// {"a1":"v1v1","a2":"v2v2"}\nvar s = "{\\"b1\\":\\"w1w1\\"}";\n')
    fi, toks, _ = cands("x/y.js", text)
    inner = [t for t in toks if fi.text[t.start:t.end] in ("v1v1", "v2v2", "w1w1")]
    assert len(inner) == 3
    for t in inner:
        assert any(o.start <= t.start and t.end <= o.end and o is not t for o in toks)


# ------------------------------------------------------------------------------------------------ comparisons

def test_compared_operand_names_the_literal():
    text = ('package x\nfunc T() {\n\tif got.Password != "Rq7vWm2kd" {\n\t}\n'
            '\tif string(pass) == "uvwqzt" {\n\t}\n\tif a <= "zzzz" {\n\t}\n}\n')
    _, _, cs = cands("x/a_test.go", text)
    assert named(cs, "Rq7vWm2kd").identifier == "password"
    assert named(cs, "uvwqzt").identifier == "pass"
    assert named(cs, "zzzz").identifier == ""


def test_compared_subscript_key_and_member():
    text = 'if kw["auth"].password != "HQXZW!b":\n    pass\nassert hdr["X-Api-Token"] == "k2m9q7z1x8"\nok = "a" == "b"\n'
    _, _, cs = cands("t/test_x.py", text)
    assert named(cs, "HQXZW!b").identifier == "password"
    assert named(cs, "k2m9q7z1x8").identifier == "x_api_token"
    assert named(cs, "b").identifier == "" if "b" in by_value(cs) else True


def test_lexer_compared_name_helper():
    t = 'x.Token === "v"'
    assert lexers.ident_before(t, t.index('"'), 0) == "Token"
    t = 'x <= "v"'
    assert lexers.ident_before(t, t.index('"'), 0) == ""
    t = 'f(a, b) != "v"'
    assert lexers.ident_before(t, t.index('"'), 0) == ""
    t = 'if mode == "fast"'
    assert lexers.ident_before(t, t.index('"'), 0) == ""          # neutral operands stay anonymous


# ------------------------------------------------------------------------------------------------ wrappers

def test_value_wrapper_assigned_to_name():
    text = ('val password = SealedValue("glnk-qrstuvwx")\nval other = load("fixture-name")\n'
            'c := Config{Password: types.StringValue("kqvbxe")}\n')
    _, _, cs = cands("t/A.kt", text)
    assert named(cs, "glnk-qrstuvwx").identifier == "password"
    assert named(cs, "fixture-name").identifier == ""
    assert named(cs, "kqvbxe").identifier == "password"


def test_wrapper_lookups_and_multi_args_get_no_name():
    text = ('token = os.getenv("SERVICE_TOKEN")\nsecret = Path("conf/secret.txt")\n'
            'password = Pair("left", "right")\nauth_ = base64.b64encode(b"qa1:zz9x").decode("ascii")\n')
    _, _, cs = cands("app/x.py", text)
    assert named(cs, "SERVICE_TOKEN").identifier == ""
    _, _, cs2 = cands("app/y.kt", 'val title = Heading("q7v2k9m4x1z8")\n')
    assert named(cs2, "q7v2k9m4x1z8").identifier == ""          # only credential names are carried over
    assert named(cs, "conf/secret.txt").identifier == ""
    assert "password" not in (named(cs, "left").identifier, named(cs, "right").identifier)
    assert named(cs, "qa1:zz9x").identifier == "auth"


# ------------------------------------------------------------------------------------------------ G3 / G4 shapes

def test_securestring_and_slash_switches():
    text = ("$p = ConvertTo-SecureString 'Zt9qwerXy' -AsPlainText -Force\n"
            ".\\tool.exe roast /user:bob /password:Kx8!mPq2z /outfile:h.txt\n"
            "See https://host.example/api/token:refresh and C:/data/passwd:old\n")
    _, _, cs = cands("docs/a.md", text)
    assert named(cs, "Zt9qwerXy").identifier == "password"
    pw = named(cs, "Kx8!mPq2z")
    assert pw.identifier == "password" and pw.syntax_role == "cli_arg" and "G3" in pw.generators
    assert all(c.syntax_role != "cli_arg" for v in ("refresh", "old") for c in by_value(cs).get(v, []))


def test_url_credentials_with_placeholder_host():
    text = ('url := fmt.Sprintf("nats://alice:qzvwk@%s:%d", h, p)\n'
            'u2 = f"redis://:Hn4kq9@{host}:6379"\nu3="amqp://bob:r7t2y@${MQ_HOST}/v"\n')
    _, _, cs = cands("x/conn.go", text)
    for v in ("qzvwk", "Hn4kq9", "r7t2y"):
        c = named(cs, v)
        assert c.kind == "url_cred" and "G4" in c.generators, v


def test_flow_mapping_in_multiline_literal():
    text = "package x\n\nconst conf = `\n  users: [ {user: svc, password: wxyz} ]\n`\n"
    _, _, cs = cands("x/conf_test.go", text)
    c = named(cs, "wxyz")
    assert c.identifier == "password" and "G3" in c.generators


def test_whole_config_value_that_is_a_variable_is_still_not_a_g3_candidate():
    text = "package x\n\nconst env = `\nPASSWORD=$DB_PASS\nMODE=fast\n`\n"
    fi = mk("x/env_test.go", text)
    out = []
    cred._g3_text(fi, candidates.TokIndex(lexers.lex(fi)), out, candidates.Watch(5))
    assert not any(fi.text[c.start:c.end] == "$DB_PASS" for c in out)


# ------------------------------------------------------------------------------------------------ contract

def test_sanitize_restore_roundtrip_with_embedded_values(tmp_path, monkeypatch):
    monkeypatch.delenv("MELLUM_KEY", raising=False)
    src = tmp_path / "src"
    (src / "t").mkdir(parents=True)
    files = {
        "t/proto_test.go": 'package t\n\nvar op = "HELLO {\\"user\\":\\"carol\\",\\"pass\\":\\"m3kq9zW7\\"}\\r\\n"\n',
        "t/conf.json": '{"blob": "{\\"seal\\":\\"k2m9q7z1x8w4v6\\"}", "n": 1}\n',
        "t/pay.log": '[2021-03-04 10:11:12] reply:{"merchant_ref":"qk52x7m19t04ab","fee":"12"}\n',
        "t/a.py": '# vault_word = "hm4k2qz8w1x"\nif cfg.password != "Rq7vWm2kd":\n    pass\n',
    }
    for rel, body in files.items():
        (src / rel).write_text(body)
    cli.run_sanitize(src, tmp_path / "o", tmp_path / "m.json")
    out = {rel: (tmp_path / "o" / rel).read_text() for rel in files}
    json.loads(out["t/conf.json"])
    compile(out["t/a.py"], "a.py", "exec")
    for rel, body in files.items():
        assert out[rel].count("\n") == body.count("\n")
    restore.restore(tmp_path / "o", tmp_path / "r", tmp_path / "m.json")
    for rel, body in files.items():
        assert (tmp_path / "r" / rel).read_text() == body


# ------------------------------------------------------------------------------------------------ generator gaps

def test_german_addresses_with_separate_street_type_or_preposition():
    from airgap.candidates import pii
    t = ("Returns go to Max Muster, Lindauer Str. 12, 81234 Freising.\nShip to Am Kirchberg 7, 12345 Musterstadt.\n"
         "Or An der Mühle 4a, 54321 Waldhausen please.\nIm Jahr 2020, 12345 Leute kamen.\n")
    got = {t[s:e] for s, e, k in pii.scan_plain(t) if k == "address"}
    assert "Lindauer Str. 12, 81234 Freising." in got or "Lindauer Str. 12, 81234 Freising" in got
    assert any(v.startswith("Am Kirchberg 7, 12345 Musterstadt") for v in got)
    assert "An der Mühle 4a, 54321 Waldhausen" in got
    assert not any(v.startswith("Im Jahr") for v in got)


def test_http_request_line_target_is_a_token_with_host_candidate():
    text = "### list\nGET https://grafana.fooqux-corp.example/api/v3/items?page=2\nAccept: */*\n"
    fi, toks, cs = cands("req/x.http", text)
    url = [t for t in toks if fi.text[t.start:t.end].startswith("https://")]
    assert url and url[0].identifier == "url" and url[0].role == "config_value"
    assert any(c.kind == "host" and c.value == "grafana.fooqux-corp.example" for c in cs)
