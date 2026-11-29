"""Round 5 / L3: values split with '+' inside a text that is itself a literal (a config held by a code raw string,
a doctest line in a docstring, a JSON fragment in a doc comment). The pieces must become G8 split parts of one
group, so a verdict on one piece reaches the other. All values are invented."""
from __future__ import annotations

from airgap import io as aio, lexers, pipeline


def _cands(rel: str, text: str):
    fi = aio.make_fileinfo(rel, text.encode())
    return fi, pipeline.gather([fi])


def _split_parts(cands, *values):
    got = {c.value: c for c in cands if c.value in values}
    assert set(got) == set(values), sorted(got)
    groups = {got[v].group for v in values}
    assert all("G8" in got[v].generators for v in values)
    assert len(groups) == 1 and next(iter(groups)).startswith("split:")
    return got


def test_concat_in_raw_string_config_go():
    text = ('package x\n\nconst cfg = `\n  storage:\n    bucket: "pails"\n'
            '    blob_thing: "Rv8mQz2k" + "Tq61wXbnLpcY"\n`\n')
    _fi, cands = _cands("cfg/conf_test.go", text)
    got = _split_parts(cands, "Rv8mQz2k", "Tq61wXbnLpcY")
    assert got["Rv8mQz2k"].identifier == "blob_thing"


def test_concat_in_raw_string_hcl_assignment():
    text = ('package x\n\nconst tf = `\n  resource "db" "main" {\n    admin_user = "ops"\n'
            '    gate_words = "vwqtnpl" + "hzkrbmdyesxuq"\n  }\n`\n')
    _fi, cands = _cands("infra/tf_test.go", text)
    _split_parts(cands, "vwqtnpl", "hzkrbmdyesxuq")


def test_concat_in_docstring_pair():
    text = ("def f():\n    \"\"\"Example.\n\n    >>> client.fetch()\n    {\n"
            "        'seal_value': 'mkrptzq' + '90417',\n    }\n    \"\"\"\n")
    _fi, cands = _cands("lib/doc.py", text)
    _split_parts(cands, "mkrptzq", "90417")


def test_concat_in_doc_comment_json():
    text = '/**\n * Body:\n * <code>{"user":"amy","seal_value":"pqz81" + "7yhv3cw"}</code>\n */\nclass F {}\n'
    _fi, cands = _cands("src/F.java", text)
    _split_parts(cands, "pqz81", "7yhv3cw")


def test_neighbour_values_of_nested_json_are_no_split():
    # two values of one escaped JSON text in a literal are separate values, not one split value
    text = 'msg = "{\\"alpha\\": \\"qwv1x\\", \\"beta\\": \\"zrt9k\\"}"\nprint(msg)\n'
    _fi, cands = _cands("app/m.py", text)
    for c in cands:
        if c.value in ("qwv1x", "zrt9k"):
            assert not c.group.startswith("split:")


def test_concat_pieces_helper():
    t = '"ab" + "cd" + "ef",'
    assert lexers._concat_pieces(t, 0, len(t)) == [(1, 3, '"'), (8, 10, '"'), (15, 17, '"')]
    for bad in ('"ab" + \'cd\'', '"ab"', '"ab" "cd"', '"ab" + cd', '"" + ""'):
        assert lexers._concat_pieces(bad, 0, len(bad)) is None


def test_plain_quoted_value_in_raw_string_unchanged():
    text = 'package x\n\nconst cfg = `\n  storage:\n    blob_thing: "Rv8mQz2kTq61wXbn"\n`\n'
    _fi, cands = _cands("cfg/plain_test.go", text)
    c = next(c for c in cands if c.value == "Rv8mQz2kTq61wXbn")
    assert c.syntax_role == "config_value" and not c.group.startswith("split:")


# ---------------------------------------------------------------------------------------------- restricted files

def _restricted(text: str):
    from airgap.candidates import cred
    fi = aio.make_fileinfo("dump/posts.ndjson", text.encode())
    fi.fmt, fi.restricted = "json", True
    return cred.generate(fi, [])


def _record(body: str) -> str:
    import json
    return json.dumps({"id": "7", "body": body}) + "\n"


def test_restricted_dump_finds_keyword_values_behind_escaped_quotes():
    filler = "".join(_record(f"<p>question {i}</p>\n<pre>x = \"y\";\n</pre>") for i in range(40))
    body = ('<pre><code>$user="ann";\n$password="wq7hzk2";\n</code></pre>\n'
            'curl http://ann:Lp3vXq9t@db.internal.test:8080/x\n'
            'Settings.Password = "Zm9vYmFyMTIz";\n')
    text = filler + _record(body) + filler
    vals = {text[c.start:c.end] for c in _restricted(text)}
    assert {"wq7hzk2", "Lp3vXq9t", "Zm9vYmFyMTIz"} <= vals


def test_restricted_value_with_escape_inside_is_not_proposed():
    filler = "".join(_record(f"<p>q {i}</p>\n\"a\"") for i in range(40))
    body = 'login = "dom\\\\user"\npassword = "ab\\"cd12"\n'
    text = filler + _record(body)
    for c in _restricted(text):
        assert "\\" not in text[c.start:c.end]
        assert text[c.start:c.end] == c.value


def test_restricted_without_escapes_skips_the_unescaped_scan():
    text = "password = 'Qx81vbnm'\n" * 3
    assert all("G3" not in c.generators for c in _restricted(text))


def test_secure_string_with_switches_first():
    text = ("Set-ADAccountPassword -Reset -NewPassword (ConvertTo-SecureString -AsPlainText 'r#8Kvq2mZ' -Force)\n"
            "$p = ConvertTo-SecureString -AsPlainText -Force -String \"Tb61qxw!\"\n")
    _fi, cands = _cands("ops/reset.ps1", text)
    vals = {c.value for c in cands if "G3" in c.generators}
    assert {"r#8Kvq2mZ", "Tb61qxw!"} <= vals
