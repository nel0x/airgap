import pytest

from airgap import filetypes
from test_lexers_helpers import mk


@pytest.mark.parametrize("rel,fmt,lang", [
    ("src/app.py", "code", "python"), ("a/b/main.go", "code", "go"), ("x.tsx", "code", "ts"),
    ("lib/Foo.java", "code", "java"), ("a.rb", "code", "ruby"), ("a.php", "code", "php"),
    ("a.rs", "code", "rust"), ("a.kt", "code", "kotlin"), ("a.cs", "code", "cs"),
    ("conf.json", "json", ""), ("deploy.yml", "yaml", ""), ("pyproject.toml", "toml", ""),
    ("setup.cfg", "ini", ""), (".env", "env", ""), (".env.production", "env", ""), ("prod.env", "env", ""),
    ("app.properties", "properties", ""), ("pom.xml", "xml", ""), ("index.html", "xml", ""),
    ("README.md", "markdown", ""), ("notes.txt", "text", ""), ("data.csv", "csv", ""),
    ("server.log", "log", ""), ("api.http", "http", ""), ("Dockerfile", "dockerfile", ""),
    ("docker/Dockerfile.dev", "dockerfile", ""), ("run.sh", "shell", ""), ("main.tf", "hcl", ""),
    ("nginx.conf", "conf", ""), ("Makefile", "shell", ""), ("Gemfile", "code", "ruby"),
])
def test_format_by_name(rel, fmt, lang):
    fi = mk(rel, "x = 1\n")
    assert fi.fmt == fmt
    assert fi.lang == lang


def test_shebang_sniffing():
    assert mk("bin/tool", "#!/usr/bin/env python3\nprint(1)\n").lang == "python"
    assert mk("bin/tool", "#!/bin/bash\necho hi\n").fmt == "shell"
    assert mk("bin/tool", "#!/usr/bin/env node\nconsole.log(1)\n").lang == "js"


def test_content_sniffing():
    assert mk("conf/settings", '{"a": {"b": "c"}}\n').fmt == "json"
    assert mk("conf/settings", "<?xml version='1.0'?><a/>\n").fmt == "xml"
    assert mk("conf/settings", "---\na: 1\nb: 2\n").fmt == "yaml"
    assert mk("conf/settings", "[main]\nk = v\nk2 = v2\nk3 = v3\n").fmt == "ini"
    assert mk("conf/settings", "A=1\nB=2\nC=3\nD=4\n").fmt == "env"


def test_roles():
    assert mk("tests/test_a.py", "x = 1\n").role == "test"
    assert mk("src/foo_test.go", "package x\n").role == "test"
    assert mk("web/app.spec.ts", "x\n").role == "test"
    assert mk("docs/guide.md", "# t\n").role == "docs"
    assert mk("README", "hello\n").role == "docs"
    assert mk("package-lock.json", '{"a": 1}\n').role == "lockfile"
    assert mk("Cargo.lock", "[[package]]\n").role == "lockfile"
    assert mk("CHANGELOG.md", "# c\n").role == "meta"
    assert mk("LICENSE", "MIT\n").role == "meta"
    assert mk("data/users.csv", "a,b\n1,2\n").role == "data"
    assert mk("src/app.py", "x = 1\n").role == "source"


def test_minified_and_restricted():
    big = "var a=" + ";".join(f"f{i}('x{i}')" for i in range(400)) + ";\n"
    fi = mk("dist/app.js", big)
    assert fi.minified and fi.role == "minified"
    assert mk("dist/app.min.js", "var a=1;\n").minified
    assert not mk("src/app.py", "x = 1\n" * 500).minified
    longline = "a" * 25_000
    fi = mk("blob.txt", longline + "\n")
    assert not fi.restricted and filetypes.long_line_spans(fi) == [(0, 25_000)]
    assert not mk("small.txt", "hello\n").restricted
    fi = mk("huge.txt", "a\n" * 2_600_000)
    assert fi.restricted


def test_testvector():
    lines = []
    for i in range(30):
        lines.append(f"Msg = {i:02x}" + "ab" * 20)
        lines.append("Key = " + "cd" * 16)
        lines.append("Tag = " + "ef" * 16)
        lines.append("")
    fi = mk("vectors/aes_kat.txt", "\n".join(lines))
    assert fi.testvector and fi.role == "testvector"
    assert not mk("src/app.py", "x = 1\n" * 100).testvector
    # a config with a few hex keys is not a test-vector file
    cfg = "\n".join(["name = demo", "mode = fast", "key = " + "ab" * 16] + [f"opt{i} = {i}" for i in range(20)])
    assert not mk("app.conf.txt", cfg).testvector


def test_binary_and_empty_do_not_crash():
    fi = mk("a.bin", "")
    assert fi.fmt in ("text", "code") and not fi.restricted
    fi = mk("img.png", "\x00\x01", classify=False)
    fi.binary = True
    from airgap import filetypes
    filetypes.classify(fi)
