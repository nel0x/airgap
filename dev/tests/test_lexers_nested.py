"""JSON text nested in a config scalar / JSON string: leaf tokens with their own key, exact source offsets."""
import json
import time

import yaml

from airgap import lexers
from test_lexers_helpers import lex, mk


def toks_by_value(rel, text):
    fi, toks = lex(rel, text)
    return fi, {fi.text[t.start:t.end]: t for t in toks}


def mask(fi, toks, values, repl="MASKED0001"):
    """Replace the exact bytes of the tokens whose content is in ``values``."""
    out, pos = [], 0
    for t in sorted(toks, key=lambda t: t.start):
        if fi.text[t.start:t.end] in values and t.start >= pos:
            out += [fi.text[pos:t.start], repl]
            pos = t.end
    out.append(fi.text[pos:])
    return "".join(out)


YAML_SQ = ("svc:\n  settings: '{\"public_id\": \"pub-4471\", \"sha256\": \"9f2c" + "ab" * 28 + "\", "
           "\"password\": \"Rk8-vQ2mZt\", \"token_ref\": \"${DB_TOKEN}\", \"port\": 5432}'\n  other: 1\n")


def test_yaml_single_quoted_json_leaves():
    fi, t = toks_by_value("c.yaml", YAML_SQ)
    pw = t["Rk8-vQ2mZt"]
    assert pw.identifier == "password" and pw.key_path == "svc.settings.password" and pw.quote == '"'
    assert t["pub-4471"].identifier == "public_id"
    assert t["${DB_TOKEN}"].identifier == "token_ref"
    assert t["5432"].identifier == "port" and t["5432"].quote == ""
    # the whole scalar stays a token as well (it can be the secret itself) and contains every leaf
    outer = t[fi.text[fi.text.index("{"):fi.text.rindex("}") + 1]]
    assert outer.identifier == "settings"
    assert outer.start < pw.start and pw.end < outer.end


def test_yaml_nested_masked_bytes_and_outer_still_parses():
    fi, toks = lex("c.yaml", YAML_SQ)
    masked = mask(fi, toks, {"Rk8-vQ2mZt"})
    assert masked.count("MASKED0001") == 1 and "Rk8-vQ2mZt" not in masked
    assert masked.replace("MASKED0001", "Rk8-vQ2mZt") == YAML_SQ
    doc = yaml.safe_load(masked)
    inner = json.loads(doc["svc"]["settings"])
    assert inner["password"] == "MASKED0001" and inner["public_id"] == "pub-4471" and inner["port"] == 5432


def test_yaml_array_and_nested_object_paths():
    src = "k: '[{\"user\": \"ann\", \"auth\": {\"secret\": \"Wd3pL9xQyz\"}}, \"plainValue99\"]'\n"
    fi, t = toks_by_value("a.yml", src)
    assert t["Wd3pL9xQyz"].key_path == "k[0].auth.secret" and t["Wd3pL9xQyz"].identifier == "secret"
    assert t["plainValue99"].key_path == "k[1]" and t["plainValue99"].identifier == "k"


def test_yaml_double_quoted_json_offsets_never_inside_escape():
    inner = '{"password": "Qm4\\"x7Zk", "id": "pub-9"}'      # JSON text with an escaped quote inside a string
    yml_body = inner.replace("\\", "\\\\").replace('"', '\\"')
    src = f'cfg: "{yml_body}"\nafter: ok\n'
    fi, toks = lex("c.yaml", src)
    kids = [t for t in toks if t.identifier in ("password", "id")]
    assert {fi.text[t.start:t.end] for t in kids} == {'Qm4\\\\\\"x7Zk', "pub-9"}
    for t in kids:
        # token boundaries are on whole escape pairs: the char before a start / after an end is an escaped quote
        assert fi.text[t.start - 2:t.start] == '\\"' and fi.text[t.end:t.end + 2] == '\\"'
        piece = fi.text[t.start:t.end]
        i = 0
        while i < len(piece):                     # no dangling backslash: every backslash starts a full pair
            if piece[i] == "\\":
                assert i + 1 < len(piece)
                i += 2
            else:
                i += 1
    masked = mask(fi, toks, {'Qm4\\\\\\"x7Zk'})
    assert yaml.safe_load(masked)["cfg"] == '{"password": "MASKED0001", "id": "pub-9"}'


def test_json_in_json_string():
    src = '{"vendor_blob": "{\\"tora\\":\\"hgra\\",\\"wpx\\":\\"379g3872v77397y68pyz\\"}", "n": "plain"}\n'
    fi, toks = lex("a.json", src)
    t = {fi.text[x.start:x.end]: x for x in toks}
    wpx = t["379g3872v77397y68pyz"]
    assert wpx.identifier == "wpx" and wpx.key_path == "vendor_blob.wpx"
    assert fi.text[wpx.start - 2:wpx.start] == '\\"' and fi.text[wpx.end:wpx.end + 2] == '\\"'
    whole = '{\\"tora\\":\\"hgra\\",\\"wpx\\":\\"379g3872v77397y68pyz\\"}'
    assert t[whole].identifier == "vendor_blob"
    masked = mask(fi, toks, {"379g3872v77397y68pyz"})
    assert json.loads(json.loads(masked)["vendor_blob"])["wpx"] == "MASKED0001"


def test_env_properties_ini_nested():
    env = "CFG='{\"user\": \"bob\", \"password\": \"Hs5tN8wVcq\"}'\nRAW={\"password\":\"Hs5tN8wVcq\"}\n" \
          "ESC=\"{\\\"password\\\":\\\"Hs5tN8wVcq\\\"}\"\n"
    fi, toks = lex(".env", env)
    pws = [t for t in toks if fi.text[t.start:t.end] == "Hs5tN8wVcq"]
    assert [t.key_path for t in pws] == ["CFG.password", "RAW.password", "ESC.password"]
    assert all(t.identifier == "password" for t in pws)
    prop = 'app.cfg={"password":"Hs5tN8wVcq","host":"db"}\n'
    fi, toks = lex("a.properties", prop)
    assert [t.key_path for t in toks if fi.text[t.start:t.end] == "Hs5tN8wVcq"] == ["app.cfg.password"]
    ini = '[db]\nopts = {"password": "Hs5tN8wVcq"}\n'
    fi, toks = lex("a.ini", ini)
    assert [t.key_path for t in toks if fi.text[t.start:t.end] == "Hs5tN8wVcq"] == ["db.opts.password"]


def test_malformed_and_unsupported_keep_the_single_token():
    cases = [
        "k: '{\"a\": \"b\"'\n",                       # unbalanced
        "k: '{\"a\": \"b\",}'\n",                     # trailing comma is not JSON
        "k: '{a: b}'\n",                              # YAML flow, not JSON
        "k: '{\"a\": \"it''s\"}'\n",                  # doubled single quote
        "k: '{}'\n",                                  # no leaves
        "k: \"{\\\"a\\\": \\\"b\\n\\\"}\"\n",     # \\n inside a double-quoted layer: not decoded
    ]
    for src in cases:
        fi, toks = lex("a.yaml", src)
        assert len(toks) == 1, (src, [fi.text[t.start:t.end] for t in toks])


def test_size_limit():
    big = '{"password": "' + "x" * 17000 + '"}'
    fi, toks = lex("a.yaml", f"k: '{big}'\n")
    assert len(toks) == 1
    ok = '{"password": "' + "x" * 15000 + '"}'
    fi, toks = lex("a.yaml", f"k: '{ok}'\n")
    assert len(toks) == 2


def test_nested_never_raises_and_is_fast():
    t0 = time.time()
    lines = [f"k{i}: '{{\"a\": \"v{i}\", \"b\": [1, 2, {{\"c\": \"w{i}\"}}]}}'\n" for i in range(3000)]
    fi = mk("a.yaml", "".join(lines))
    toks = lexers.lex(fi)
    assert time.time() - t0 < 5 and len(toks) >= 9000
    for junk in ["k: '{\"", "k: '{\"a\":\"\\", "k: \"{\\\"a\\\":\\\"\\\\\"", "k: '[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]'",
                 "k: '" + "[" * 5000 + "]" * 5000 + "'"]:
        lexers.lex(mk("a.yaml", junk + "\n"))
