import random
import time

import pytest

from airgap import lexers
from test_lexers_helpers import check_invariants, lex, mk, tok, vals


def contents(rel, text, role=None):
    return [v for v, _ in vals(rel, text, role)]


# ------------------------------------------------------------------ python
def test_python_basic_and_identifier():
    src = 'DB_PASS = "hun\\"ter2"  # note: pw is x9y8\nx: str = \'abc12\'\nd = {"api_key": "k123456"}\nconnect(password=r"a\\b")\n'
    t = tok("a.py", src, 'hun\\"ter2')
    assert t.identifier == "DB_PASS" and t.quote == '"' and not t.raw
    assert tok("a.py", src, "abc12").identifier == "x"
    assert tok("a.py", src, "k123456").identifier == "api_key"
    t = tok("a.py", src, "a\\b")
    assert t.identifier == "password" and t.raw
    assert "note: pw is x9y8" in contents("a.py", src, "comment")


def test_python_prefix_and_triple():
    src = 'a = b"bytes1"\nb = f"fmt{x}"\nc = """one\nkey = v1234\n  two"""\nd = \'\'\'q\'\'\'\n'
    fi, toks = lex("a.py", src)
    cs = [fi.text[t.start:t.end] for t in toks]
    assert "bytes1" in cs and "fmt{x}" in cs
    grp = [t for t in toks if t.group and t.quote == '"""']
    assert len({t.group for t in toks if t.group}) == 1
    assert [fi.text[t.start:t.end] for t in toks if t.group] == ["one", "v1234", "two"]
    assert tok("a.py", src, "q").quote == "'''"
    assert len(grp) >= 2


def test_python_comment_hash_inside_string_is_not_comment():
    src = 's = "a # b"  # real comment\n'
    assert contents("a.py", src, "comment") == ["real comment"]
    assert "a # b" in contents("a.py", src, "string_literal")


def test_python_crlf():
    src = 'a = "one11"\r\nb = """x\r\ny12345\r\n"""\r\n# cm\r\n'
    fi, toks = lex("a.py", src)
    cs = [fi.text[t.start:t.end] for t in toks]
    assert cs == ["one11", "x", "y12345", "cm"]


# ------------------------------------------------------------------ js / ts
def test_js_template_regex_and_comments():
    src = ("const token = `abc${x + \"in12\"}def`;\nlet r = /[\"']/g; const k = 'v\\'q';\n"
           "// com ment\nobj.pw = \"zzzz\";\n/* block\n * more text\n */\n")
    fi, toks = lex("a.js", src)
    cs = {fi.text[t.start:t.end]: t for t in toks}
    assert cs["abc"].identifier == "token" and cs["abc"].quote == "`"
    assert cs["def"].identifier == "token" and cs["abc"].group == cs["def"].group != ""
    assert cs["in12"].identifier == ""
    assert cs["v\\'q"].identifier == "k"
    assert cs["zzzz"].identifier == "pw"
    assert [fi.text[t.start:t.end] for t in toks if t.role == "comment"] == ["com ment", "block", "more text"]


def test_js_multiline_template():
    src = "const t = `line one\nname = valu1\n`;\n"
    fi, toks = lex("a.ts", src)
    assert [fi.text[t.start:t.end] for t in toks] == ["line one", "valu1"]
    assert toks[1].identifier == "name" and toks[0].group == toks[1].group


def test_js_arrow_and_object_keys():
    src = "const cfg = { secret: 'abcd1234', 'api-key': \"zz99\" };\n"
    assert tok("a.js", src, "abcd1234").identifier == "secret"
    assert tok("a.js", src, "zz99").identifier == "api-key"


# ------------------------------------------------------------------ go / rust / c / java / cs
def test_go_raw_string_and_var():
    src = 'var password string = "pw1234"\nconst k = `raw\nline2`\nx := "qq77"\nc := \'a\'\n'
    fi, toks = lex("a.go", src)
    cs = {fi.text[t.start:t.end]: t for t in toks}
    assert cs["pw1234"].identifier == "password"
    assert cs["raw"].raw and cs["raw"].quote == "`" and cs["raw"].identifier == "k"
    assert cs["line2"].group == cs["raw"].group != ""
    assert cs["qq77"].identifier == "x"
    assert "a" not in cs


def test_rust_raw_and_lifetime():
    src = 'let a = r#"he"llo"#; let c = \'x\'; fn f<\'a>() {} let s = "str99";\n'
    fi, toks = lex("a.rs", src)
    cs = {fi.text[t.start:t.end]: t for t in toks}
    assert cs['he"llo'].raw and cs['he"llo'].identifier == "a"
    assert cs["str99"].identifier == "s"


def test_c_family_escapes_and_char():
    src = 'char *p = "a\\"b"; char c = \'"\'; const char *q = "tail";\n'
    assert contents("a.c", src) == ['a\\"b', "tail"]


def test_java_text_block():
    src = 'String s = """\n    user = bob\n    plain text\n    """;\nString p = "pw\\"x";\n'
    fi, toks = lex("A.java", src)
    cs = [(fi.text[t.start:t.end], t.identifier) for t in toks]
    assert ("bob", "user") in cs and ("plain text", "s") in cs and ('pw\\"x', "p") in cs


def test_csharp_verbatim_and_cpp_raw():
    assert contents("a.cs", 'var p = @"C:\\dir\\f""q";\n') == ['C:\\dir\\f""q']
    assert contents("a.cpp", 'auto s = R"x(a "b" c)x";\n') == ['a "b" c']
    t = tok("a.cs", 'var p = @"C:\\dir";\n', "C:\\dir")
    assert t.raw


def test_kotlin_swift_scala_block_comments_nest():
    for rel in ("a.kt", "a.swift", "a.scala", "a.rs"):
        src = '/* a /* nested */ still comment */ val x = "valu1"\n'
        assert contents(rel, src, "string_literal") == ["valu1"], rel


# ------------------------------------------------------------------ ruby / php / shell
def test_ruby():
    src = 'pw = "a#{h["k"]}b"\nx = <<~EOS\n  key: val12\nEOS\n=begin\ncommented\n=end\ny = %q(raw text)\n'
    fi, toks = lex("a.rb", src)
    cs = [(fi.text[t.start:t.end], t.identifier) for t in toks]
    assert ("a", "pw") in cs and ("b", "pw") in cs and ("val12", "key") in cs
    assert ("raw text", "y") in cs
    assert [fi.text[t.start:t.end] for t in toks if t.role == "comment"] == ["commented"]


def test_php():
    src = "<?php $pw = 'it\\'s'; $a = \"xx11\"; echo <<<EOT\nhello there\nEOT;\n# hash cm\n$m['key'] = 'v9';\n"
    fi, toks = lex("a.php", src)
    cs = [(fi.text[t.start:t.end], t.identifier) for t in toks]
    assert ("it\\'s", "pw") in cs and ("xx11", "a") in cs and ("hello there", "") in cs and ("v9", "key") in cs
    assert [fi.text[t.start:t.end] for t in toks if t.role == "comment"] == ["hash cm"]


def test_shell():
    src = ("export FOO=bar12\nPASS=\"x y\"\ncat <<EOF\nuser=admin\nplain line\nEOF\n"
           "echo 'raw $x' # cmt\ncurl --token=abc999 url\necho $#  # c2\n")
    fi, toks = lex("a.sh", src)
    cs = {fi.text[t.start:t.end]: t for t in toks}
    assert cs["bar12"].identifier == "FOO" and cs["bar12"].role == "config_value"
    assert cs["x y"].identifier == "PASS"
    assert cs["admin"].identifier == "user"
    assert cs["plain line"].group == cs["admin"].group
    assert cs["raw $x"].raw
    assert cs["abc999"].identifier == "token"
    assert [fi.text[t.start:t.end] for t in toks if t.role == "comment"] == ["cmt", "c2"]


def test_shell_heredoc_quoted_is_raw_and_dash_strips_tabs():
    src = "cat <<-'END'\n\ta=b12\n\tEND\necho \"after\"\n"
    fi, toks = lex("a.sh", src)
    cs = {fi.text[t.start:t.end]: t for t in toks}
    assert cs["b12"].raw
    assert "after" in cs


def test_sql_lua_css_powershell():
    assert contents("a.sql", "-- cm here\nSELECT 'it''s' /* x */;\n", "string_literal") == ["it''s"]
    assert contents("a.lua", 'x = "s1" --[[ blk\nmore ]] y = [[long\nstr]]\n', "comment") == ["blk", "more"]
    assert contents("a.css", "a { font-family: \"Fira Code\"; } /* cm */\n", "string_literal") == ["Fira Code"]
    fi, toks = lex("a.ps1", "$p = 'sec''ret'\n$h = @\"\nbody1\n\"@\n# cm\n")
    cs = [fi.text[t.start:t.end] for t in toks]
    assert "sec''ret" in cs and "body1" in cs and "cm" in cs


# ------------------------------------------------------------------ json
def test_json_paths_and_escapes():
    src = '{"a": {"b": ["xxxx", {"c": "dddd"}], "n": 12345, "t": true}, "pw": "s\\"q"}'
    fi, toks = lex("a.json", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["xxxx"].key_path == "a.b[0]" and got["xxxx"].identifier == "b"
    assert got["dddd"].key_path == "a.b[1].c" and got["dddd"].identifier == "c"
    assert got["12345"].role == "config_value"
    assert got['s\\"q'].key_path == "pw" and got['s\\"q'].quote == '"'
    assert "true" not in got and "a" not in got  # keys are not emitted


def test_json_top_level_array_comments_crlf():
    src = '// head\r\n[\r\n  "first1",\r\n  {"k": "second"} /* tail */\r\n]\r\n'
    fi, toks = lex("a.json", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["first1"].key_path == "[0]"
    assert got["second"].key_path == "[1].k"
    assert got["head"].role == "comment" and got["tail"].role == "comment"


def test_json_malformed_does_not_raise():
    for src in ['{"a": ', '{"a" "b" ] ]]', '"unterminated', '{"a": "x\ny"}', "}}}{{{", '{"a":"b"}{"c":"dddd"}']:
        lex("a.json", src)


# ------------------------------------------------------------------ yaml
YAML = """a:
  b: hello
  c: "quoted \\" v"  # c
  d: |
    line1
    line2
  e: [x1, "y 2", {k: vv}]
  multi: first part
    second part
list:
  - one1
  - name: foo
    pw: bar # c
  -
    deep: z
- stray: 1
"""


def test_yaml_structure():
    fi, toks = lex("a.yaml", YAML)
    got = {}
    for t in toks:
        got.setdefault(fi.text[t.start:t.end], t)
    assert got["hello"].key_path == "a.b" and got["hello"].identifier == "b"
    assert got['quoted \\" v'].quote == '"'
    assert got["line1"].group == got["line2"].group != "" and got["line1"].identifier == "d"
    assert got["x1"].key_path == "a.e[0]" and got["y 2"].key_path == "a.e[1]"
    assert got["vv"].identifier == "k" and got["vv"].key_path == "a.e[2].k"
    assert got["one1"].key_path == "list[0]" and got["one1"].identifier == "list"
    assert got["foo"].key_path == "list[1].name"
    assert got["bar"].key_path == "list[1].pw"
    assert got["z"].key_path == "list[2].deep"
    assert got["first part"].group == got["second part"].group != ""
    assert got["c"].role == "comment"


def test_yaml_multiline_quoted_and_anchor_and_invalid():
    src = 'k: "start of\n  middle\n  end"\nanc: &a value1\nref: *a\nbad: [unclosed\n  :::\n\ttabs: here\n'
    fi, toks = lex("a.yml", src)
    cs = [fi.text[t.start:t.end] for t in toks]
    assert cs[:3] == ["start of", "middle", "end"]
    assert "value1" in cs and "*a" not in cs


def test_yaml_compose_style_env_list():
    src = "services:\n  app:\n    environment:\n      - DB_URL=postgres://u:p@h/db\n      - TOKEN=abc123xyz\n"
    fi, toks = lex("docker-compose.yml", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    t = got["DB_URL=postgres://u:p@h/db"]
    assert t.key_path == "services.app.environment[0]" and t.identifier == "environment"


# ------------------------------------------------------------------ toml / ini / env / properties
def test_toml():
    src = ('[sec]\nk = "v1abc"\narr = [\n "a1ab",\n "b2cd"\n]\nt = {u = "xxxx", p = \'yyyy\'}\n'
           'ml = """\nabc12\ndef34"""\n[[items.x]]\nname = "n1"  # trailing\na.b = "dotted"\n')
    fi, toks = lex("a.toml", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["v1abc"].key_path == "sec.k" and got["v1abc"].identifier == "k"
    assert got["a1ab"].key_path == "sec.arr[0]" and got["b2cd"].key_path == "sec.arr[1]"
    assert got["xxxx"].key_path == "sec.t.u" and got["yyyy"].raw
    assert got["abc12"].group == got["def34"].group != "" and got["abc12"].quote == '"""'
    assert got["n1"].key_path == "items.x.name"
    assert got["dotted"].key_path == "items.x.a.b" and got["dotted"].identifier == "b"
    assert got["trailing"].role == "comment"


def test_toml_invalid_recovers():
    src = 'a = [\n"x1x1",\nb = "after1"\n[s]\nc = "last11"\n'
    fi, toks = lex("a.toml", src)
    assert "last11" in [fi.text[t.start:t.end] for t in toks]


def test_ini_env_properties():
    ini = "; c1\n[db]\nuser = bob\npass: s3cret # inline\nurl = \"http://x\"\n\n[other]\nlong = line1\n  line2\n"
    fi, toks = lex("a.ini", ini)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["s3cret"].key_path == "db.pass" and got["s3cret"].identifier == "pass"
    assert got["bob"].key_path == "db.user"
    assert got["http://x"].quote == '"'
    assert got["line2"].identifier == "long" and got["line1"].group == got["line2"].group != ""
    assert got["c1"].role == "comment"

    env = 'A=1\nexport B="q w"\nC=\'x1\' # c\nKEY="-----BEGIN\nabc\n-----END"\nNEXT=after\r\n'
    fi, toks = lex(".env", env)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["q w"].identifier == "B"
    assert got["x1"].raw
    assert got["-----BEGIN"].group == got["abc"].group == got["-----END"].group != ""
    assert got["after"].identifier == "NEXT"

    prop = "# c\nk.one=v1\nk.two = v 2\nk.three:v3\nk.four v4\nlong=a\\\n  b\n"
    fi, toks = lex("a.properties", prop)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["v1"].identifier == "k.one" and got["v 2"].identifier == "k.two"
    assert got["v3"].identifier == "k.three" and got["v4"].identifier == "k.four"
    assert got["a"].group == got["b"].group != ""


# ------------------------------------------------------------------ xml / html
def test_xml():
    src = ('<?xml version="1.0"?>\n<cfg xmlns="urn:x"><b k="v1">text1</b><add key="ApiKey" value="xyz"/>\n'
           '<entry name="n"><![CDATA[\nlogin=u1\n]]></entry><!-- a\n b --></cfg>\n')
    fi, toks = lex("a.xml", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["v1"].identifier == "k" and got["v1"].key_path == "cfg.b@k"
    assert got["text1"].identifier == "b" and got["text1"].key_path == "cfg.b"
    assert got["xyz"].identifier == "ApiKey"
    assert got["u1"].identifier == "login"
    assert "urn:x" not in got
    assert got["a"].role == "comment" and got["b"].role == "comment"


def test_html_script_is_lexed_as_js():
    src = '<html><body><p>Hello there</p><script>var token = "abc123";</script></body></html>'
    fi, toks = lex("a.html", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["abc123"].identifier == "token"
    assert got["Hello there"].role == "prose"


# ------------------------------------------------------------------ prose / markdown / log
def test_markdown_prose_and_fences():
    src = "# Title\nsome  text here  \n\n```\nkey=val12 \"q s\"\n```\n- item\n"
    fi, toks = lex("README.md", src)
    prose = [fi.text[t.start:t.end] for t in toks if t.role == "prose"]
    assert prose == ["# Title", "some  text here", "```", 'key=val12 "q s"', "```", "- item"]
    got = {fi.text[t.start:t.end]: t for t in toks if t.role != "prose"}
    assert got["val12"].identifier == "key" and got["q s"].quote == '"'


def test_plain_text_and_log_are_prose():
    fi, toks = lex("notes.txt", "login: admin pw: x1y2z3\n\nsecond line\r\nthird")
    assert [fi.text[t.start:t.end] for t in toks] == ["login: admin pw: x1y2z3", "second line", "third"]
    assert all(t.role == "prose" for t in toks)
    fi, toks = lex("app.log", "2024 INFO started\n")
    assert [t.role for t in toks] == ["prose"]


def test_unknown_format_uses_generic():
    src = 'name = "valu99"  # trailing note\nuser: bob1\nhost=ex.com -- sql style\n'
    fi, toks = lex("weird.zzz", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["valu99"].identifier == "name"
    assert got["bob1"].identifier == "user"
    assert got["ex.com"].identifier == "host"
    assert got["trailing note"].role == "comment"


# ------------------------------------------------------------------ dockerfile / conf / hcl / csv
def test_dockerfile():
    src = ('FROM x\nENV A=1 B="two w"\nENV K v v\nARG TOKEN=abc12\nRUN echo "hi" \\\n  && P=zz cmd\n'
           'LABEL maintainer="me"\n# c\n')
    fi, toks = lex("Dockerfile", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["1"].identifier == "A" and got["two w"].identifier == "B" and got["two w"].quote == '"'
    assert got["v v"].identifier == "K"
    assert got["abc12"].identifier == "TOKEN"
    assert got["hi"].role == "string_literal"
    assert got["zz"].identifier == "P"
    assert got["me"].identifier == "maintainer"
    assert got["c"].role == "comment"


def test_nginx_conf():
    src = ("server {\n  listen 80;\n  proxy_set_header Authorization \"Bearer abc\";\n  # c\n"
           "  location / { set $x 'v1v1'; }\n}\n")
    fi, toks = lex("nginx.conf", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["80"].identifier == "listen" and got["80"].key_path == "server.listen"
    assert got["Bearer abc"].identifier == "Authorization" and got["Bearer abc"].quote == '"'
    assert got["v1v1"].identifier == "$x"
    assert got["c"].role == "comment"


def test_hcl():
    src = 'resource "aws_db" "main" {\n  password = "pw1234"\n  # cm\n  tags = {\n    owner = "me"\n  }\n}\nvariable "x" {}\n'
    fi, toks = lex("main.tf", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["pw1234"].identifier == "password"
    assert got["pw1234"].key_path == "resource.aws_db.main.password"
    assert got["me"].key_path.endswith("tags.owner")


def test_csv():
    src = 'name,secret\nbob,"s3 cret"\nal,x9y8z7\n'
    fi, toks = lex("data.csv", src)
    got = {fi.text[t.start:t.end]: t for t in toks}
    assert got["s3 cret"].identifier == "secret" and got["s3 cret"].quote == '"'
    assert got["bob"].identifier == "name"


# ------------------------------------------------------------------ robustness
def test_restricted_and_binary_return_empty():
    fi = mk("a.py", 'x = "' + "a" * 30000 + '"\n')
    assert not fi.restricted and lexers.lex(fi) == []     # the over-long line itself is not lexed
    fi = mk("a.py", "x = 1\n" * 900_000)
    assert fi.restricted and lexers.lex(fi) == []
    fi = mk("a.py", 'x = "abc"\n')
    fi.binary = True
    assert lexers.lex(fi) == []
    assert lexers.lex(mk("a.py", "")) == []


def test_unterminated_and_weird_inputs():
    samples = ['x = "abc', "x = 'abc\n", 's = """never closed\nmore', "const a = `x${", "<a b='", "[a\n",
               "k: |\n", "{{{{", "a = \\", "/* open", "<!-- open", "<![CDATA[ open", "<a><b></a>", "\x00\x01\x02",
               "x = r#\"abc", 'R"d(abc', "<<EOF\nbody", "%q(abc", "k = '''abc", "=begin\nabc"]
    for rel in ("a.py", "a.js", "a.go", "a.rs", "a.rb", "a.php", "a.sh", "a.json", "a.yaml", "a.toml", "a.ini",
                ".env", "a.xml", "README.md", "a.conf", "Dockerfile", "a.tf", "a.csv", "a.c", "a.cs", "a.java",
                "a.sql", "a.lua", "a.zzz", "a.properties", "a.html", "a.ps1", "a.kt", "a.swift", "a.scala"):
        for s in samples:
            lex(rel, s)


@pytest.mark.parametrize("seed", range(6))
def test_random_bytes_fuzz(seed):
    rng = random.Random(seed)
    rels = ["a.py", "a.js", "a.go", "a.rs", "a.rb", "a.php", "a.sh", "a.json", "a.yaml", "a.toml", "a.ini",
            ".env", "a.xml", "README.md", "a.conf", "Dockerfile", "a.tf", "a.csv", "a.c", "a.cs", "a.java",
            "a.sql", "a.lua", "a.zzz", "a.properties", "a.html", "a.ps1", "a.kt", "notes.txt"]
    alphabet = list("\"'`#/*\\$@{}[]()<>=:;,.-_ \t\n\r%!&|~^?abcXYZ019") + ["\r\n", '"""', "<<EOF\n", "EOF\n", "${", "#{"]
    for _ in range(120):
        if rng.random() < 0.5:
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 400)))
        else:
            data = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 300))).encode()
        text = data.decode("utf-8", "surrogateescape")
        for rel in rng.sample(rels, 8):
            fi = mk(rel, text)
            toks = lexers.lex(fi)
            check_invariants(fi, toks)


# ------------------------------------------------------------------ performance
def test_large_json_fast():
    items = ",\n".join('{"id": %d, "name": "user%d", "token": "tk%08d", "tags": ["a%d", "b%d"]}' % (i, i, i, i, i)
                       for i in range(45000))
    src = "[\n" + items + "\n]"
    fi = mk("big.json", src)
    assert len(src) > 3_000_000 and not fi.restricted
    t0 = time.time()
    toks = lexers.lex(fi)
    assert time.time() - t0 < 10
    assert len(toks) > 100000


def test_large_python_fast():
    line = 'x_%d = {"key": "value%d", \'other\': f"a{b}c"}  # comment number %d\n'
    src = "".join(line % (i, i, i) for i in range(40000))
    fi = mk("big.py", src)
    fi.restricted = False
    t0 = time.time()
    toks = lexers.lex(fi)
    assert time.time() - t0 < 10
    assert len(toks) > 100000


def test_long_line_unrestricted_does_not_go_quadratic():
    src = "var a=" + ";".join('f("k%d","v%d")' % (i, i) for i in range(30000)) + ";\n"
    fi = mk("m.js", src)
    assert not fi.restricted
    t0 = time.time()
    toks = lexers._dispatch(fi)
    assert time.time() - t0 < 5
    assert len(toks) == 60000
