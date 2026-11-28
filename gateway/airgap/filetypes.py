"""File classification (spec 6.2): format, language, role, test-vector / minified / restricted flags.

``classify(fi)`` only looks at the path, the first few KB of text and simple line statistics. It never raises.
"""
from __future__ import annotations

import dataclasses
import re

from .model import FileInfo

RESTRICT_BYTES = 5_000_000
RESTRICT_LINE = 20_000
MINIFIED_MEAN_LINE = 500
MINIFIED_MIN_SIZE = 2_000

# ---------------------------------------------------------------------------------------------
# extension / name tables
# ---------------------------------------------------------------------------------------------
_LANG_EXT = {
    "py": "python", "pyi": "python", "pyw": "python", "pyx": "python",
    "js": "js", "mjs": "js", "cjs": "js", "jsx": "js",
    "ts": "ts", "tsx": "ts", "mts": "ts", "cts": "ts",
    "java": "java", "go": "go", "rb": "ruby", "rake": "ruby", "gemspec": "ruby", "php": "php", "phtml": "php",
    "c": "c", "h": "c", "cc": "cpp", "cpp": "cpp", "cxx": "cpp", "hpp": "cpp", "hh": "cpp", "hxx": "cpp",
    "ino": "cpp", "cs": "cs", "kt": "kotlin", "kts": "kotlin", "rs": "rust", "swift": "swift",
    "scala": "scala", "sc": "scala", "sbt": "scala", "sql": "sql", "lua": "lua", "pl": "perl", "pm": "perl",
    "r": "r", "groovy": "groovy", "gradle": "groovy", "dart": "dart", "css": "css", "scss": "scss",
    "less": "scss", "ps1": "powershell", "psm1": "powershell", "psd1": "powershell", "m": "c", "mm": "cpp",
    "vb": "", "zig": "c", "v": "c", "sol": "c", "proto": "c", "thrift": "c",
}
_FMT_EXT = {
    "json": "json", "jsonc": "json", "json5": "json", "geojson": "json", "ipynb": "json", "jsonl": "json",
    "ndjson": "json", "webmanifest": "json",
    "yml": "yaml", "yaml": "yaml", "toml": "toml",
    "ini": "ini", "cfg": "ini", "cnf": "ini", "desktop": "ini", "inf": "ini", "service": "ini",
    "timer": "ini", "socket": "ini", "editorconfig": "ini", "gitconfig": "ini", "npmrc": "ini",
    "env": "env", "properties": "properties", "prefs": "properties",
    "xml": "xml", "html": "xml", "htm": "xml", "xhtml": "xml", "svg": "xml", "xsd": "xml", "xsl": "xml",
    "xslt": "xml", "plist": "xml", "csproj": "xml", "vbproj": "xml", "fsproj": "xml", "props": "xml",
    "targets": "xml", "wsdl": "xml", "xaml": "xml", "resx": "xml", "fxml": "xml", "vue": "xml",
    "svelte": "xml", "jsp": "xml", "config": "xml", "manifest": "xml", "pom": "xml", "kml": "xml",
    "md": "markdown", "markdown": "markdown", "mdx": "markdown", "rst": "markdown", "adoc": "markdown",
    "asciidoc": "markdown", "org": "markdown",
    "csv": "csv", "tsv": "csv", "log": "log", "http": "http", "rest": "http",
    "dockerfile": "dockerfile", "sh": "shell", "bash": "shell", "zsh": "shell", "ksh": "shell",
    "bats": "shell", "mk": "shell", "envrc": "shell",
    "tf": "hcl", "tfvars": "hcl", "hcl": "hcl", "nomad": "hcl",
    "conf": "conf", "htaccess": "conf", "cf": "conf",
    "txt": "text", "text": "text",
}
_NAME_FMT = {
    "dockerfile": ("dockerfile", ""), "containerfile": ("dockerfile", ""),
    "makefile": ("shell", ""), "gnumakefile": ("shell", ""),
    ".env": ("env", ""), ".envrc": ("shell", ""),
    ".babelrc": ("json", ""), ".eslintrc": ("json", ""), ".prettierrc": ("json", ""), ".stylelintrc": ("json", ""),
    ".gitconfig": ("ini", ""), ".editorconfig": ("ini", ""), ".npmrc": ("ini", ""), ".pypirc": ("ini", ""),
    ".yarnrc": ("ini", ""), ".s3cfg": ("ini", ""), "credentials": ("ini", ""), "config": ("text", ""),
    ".netrc": ("conf", ""), "_netrc": ("conf", ""), ".htaccess": ("conf", ""), ".htpasswd": ("text", ""),
    "pipfile": ("toml", ""), "gemfile": ("code", "ruby"), "rakefile": ("code", "ruby"),
    "vagrantfile": ("code", "ruby"), "podfile": ("code", "ruby"), "fastfile": ("code", "ruby"),
    "brewfile": ("code", "ruby"), "jenkinsfile": ("code", "groovy"), "procfile": ("text", ""),
    ".bashrc": ("shell", ""), ".bash_profile": ("shell", ""), ".profile": ("shell", ""),
    ".zshrc": ("shell", ""), ".zshenv": ("shell", ""), ".bash_aliases": ("shell", ""),
    "pom.xml": ("xml", ""),
}
_PROSE_EXT = {"txt", "text", "md", "markdown", "mdx", "rst", "adoc", "asciidoc", "org", "log", "out", "notes",
              "me", "1", "man", "diff", "patch"}
_PROSE_NAMES = {"readme", "license", "licence", "copying", "authors", "contributors", "changelog", "changes",
                "history", "notice", "news", "todo", "install", "maintainers", "thanks", "credits", "contributing",
                "security", "support", "faq", "notes", "release", "releases", "codeowners", "version", "manifest"}

_LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "poetry.lock",
    "pipfile.lock", "cargo.lock", "gemfile.lock", "go.sum", "mix.lock", "flake.lock", "bun.lock", "bun.lockb",
    "packages.lock.json", "gradle.lockfile", "podfile.lock", "pubspec.lock", "uv.lock", "conan.lock",
    ".terraform.lock.hcl", "cartfile.resolved", "paket.lock", "shrinkwrap.yaml", "go.work.sum",
}
_META_STEMS = {"changelog", "changes", "history", "authors", "contributors", "maintainers", "license", "licence",
               "copying", "notice", "codeowners", "contributing", "code_of_conduct", "news", "thanks", "credits",
               "patents", "unlicense"}
_META_NAMES = {".gitignore", ".gitattributes", ".mailmap", ".dockerignore", ".npmignore", ".gitmodules",
               ".git-blame-ignore-revs"}
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testing", "fixtures", "fixture", "testdata",
              "test_data", "test-data", "mocks", "__mocks__", "__fixtures__", "e2e", "cypress", "testsuite"}
_DOC_DIRS = {"docs", "doc", "documentation", "wiki", "manual", "man", "guides", "guide"}
_DATA_EXT = {"csv", "tsv", "jsonl", "ndjson", "dat", "dump", "ldif"}

_TEST_FILE = re.compile(
    r"(?:^test_.*\.\w+$|^.*_tests?\.\w+$|^.*\.(?:test|spec)\.\w+$|^.*_spec\.\w+$|^conftest\.py$"
    r"|^.*Tests?\.(?:java|kt|cs|scala|swift|php|groovy)$|^.*IT\.java$)")
_VECTOR_NAME = re.compile(r"(?:vector|\bkat\b|\.rsp$|\.vec$|\.req$|known[-_]?answer|wycheproof)", re.I)
_VECTOR_LINE = re.compile(r"[ \t]*([A-Za-z][\w .\-]{0,30}?)[ \t]*[=:][ \t]*(?:0x)?[0-9a-fA-F]{16,}[ \t]*$")
_KV_LINE = re.compile(r"[ \t]*[\w.\-]+[ \t]*[:=]")
_SHEBANG = re.compile(r"#!\s*(?:/usr/bin/env\s+(?:-\S+\s+)?|/\S*/)?([A-Za-z][\w.\-]*)")
_SHEBANG_MAP = {"sh": ("shell", ""), "bash": ("shell", ""), "zsh": ("shell", ""), "ksh": ("shell", ""),
                "dash": ("shell", ""), "ash": ("shell", ""), "python": ("code", "python"),
                "python2": ("code", "python"), "python3": ("code", "python"), "node": ("code", "js"),
                "nodejs": ("code", "js"), "deno": ("code", "ts"), "ruby": ("code", "ruby"),
                "perl": ("code", "perl"), "php": ("code", "php"), "lua": ("code", "lua"),
                "pwsh": ("code", "powershell"), "groovy": ("code", "groovy"), "Rscript": ("code", "r")}
_INI_SECTION = re.compile(r"\s*\[[^\]\r\n]{1,80}\]\s*$", re.M)


def _split_name(rel: str) -> tuple[str, str, str, list[str]]:
    parts = rel.replace("\\", "/").split("/")
    base = parts[-1]
    lower = base.lower()
    ext = lower.rsplit(".", 1)[1] if "." in lower.strip(".") else ""
    return base, lower, ext, [p.lower() for p in parts[:-1]]


def prose_like(rel: str) -> bool:
    """True when a fmt == 'text' file is human prose (lexers.lex then emits prose tokens, not generic ones)."""
    _, lower, ext, _ = _split_name(rel)
    if ext in _PROSE_EXT:
        return True
    if ext == "":
        return lower.lstrip(".").split("_")[0].split("-")[0] in _PROSE_NAMES
    stem = lower.rsplit(".", 1)[0]
    return stem in _PROSE_NAMES and ext in ("txt", "md", "rst")


def _sniff(text: str) -> tuple[str, str]:
    head = text[:4096].lstrip("﻿")
    if not head.strip():
        return "text", ""
    first = head.lstrip()
    if first.startswith("#!"):
        m = _SHEBANG.match(first)
        if m:
            hit = _SHEBANG_MAP.get(m.group(1)) or _SHEBANG_MAP.get(m.group(1).rstrip("0123456789."))
            if hit:
                return hit
    if first[:5] == "<?xml" or first[:9].lower() == "<!doctype" or first[:5].lower() == "<html":
        return "xml", ""
    if first[:5] == "<?php":
        return "code", "php"
    if first[0] in "{[":
        tail = text[-512:].rstrip()
        if tail[-1:] in "}]" and '"' in head[:400]:
            return "json", ""
    if first[:3] == "---" and "\n" in first[:200]:
        return "yaml", ""
    if first[:5] == "FROM " or first[:5] == "ARG  ":
        return "dockerfile", ""
    lines = [ln for ln in head.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";"))][:40]
    if len(lines) >= 3:
        if _INI_SECTION.match(lines[0]) and any("=" in ln for ln in lines[1:]):
            return "ini", ""
        if sum(1 for ln in lines if re.match(r"[A-Za-z_][\w.]*=", ln)) >= max(3, int(len(lines) * 0.6)):
            return "env", ""
        if sum(1 for ln in lines if re.match(r"\s*(?:- )?[\w.\-]+:(?:\s|$)", ln)) >= max(3, int(len(lines) * 0.7)):
            return "yaml", ""
    return "text", ""


def _is_testvector(fi: FileInfo, lower: str) -> bool:
    text = fi.text
    if len(text) < 200:
        return False
    hinted = bool(_VECTOR_NAME.search(lower))
    n = hit = 0
    names: set[str] = set()
    for line in text[:300_000].split("\n", 6000)[:6000]:
        s = line.strip()
        if not s or s[0] in "#;/":
            continue
        n += 1
        m = _VECTOR_LINE.match(line)
        if m:
            hit += 1
            names.add(m.group(1).strip().lower())
    if hit < (3 if hinted else 8):
        return False
    return hit >= 0.4 * n and len(names) * 3 <= hit + 2


def _line_stats(fi: FileInfo) -> tuple[int, int]:
    """(number of lines, longest line in chars)."""
    ls = fi.line_starts
    n = len(fi.text)
    if ls:
        longest = 0
        prev = ls[0]
        for cur in ls[1:]:
            if cur - prev > longest:
                longest = cur - prev
            prev = cur
        if n - prev > longest:
            longest = n - prev
        return len(ls), longest
    if not n:
        return 0, 0
    lines = fi.text.split("\n")
    return len(lines), max(map(len, lines))


def classify(fi: FileInfo) -> None:
    try:
        _classify(fi)
    except Exception:  # never fail the pipeline on classification
        fi.fmt, fi.lang, fi.role = "text", "", "source"
        fi.testvector = fi.minified = False


def _classify(fi: FileInfo) -> None:
    base, lower, ext, dirs = _split_name(fi.rel)
    fmt, lang = "text", ""

    # name based
    if lower in _NAME_FMT:
        fmt, lang = _NAME_FMT[lower]
    elif lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        fmt = "dockerfile"
    elif lower.startswith(".env.") or lower.startswith("env.") or lower.endswith(".env"):
        fmt = "env"
    elif lower.endswith(".tf.json") or lower.endswith(".tfvars.json"):
        fmt = "json"
    elif ext in _LANG_EXT and _LANG_EXT[ext]:
        fmt, lang = "code", _LANG_EXT[ext]
        if lower.endswith(".gradle.kts"):
            lang = "kotlin"
    elif ext in _FMT_EXT:
        fmt = _FMT_EXT[ext]
    elif lower.endswith("rc") and ext == "" and lower.startswith("."):
        fmt = "ini"

    unknown = fmt == "text" and ext not in _PROSE_EXT and not prose_like(fi.rel) and lower not in _NAME_FMT
    if fi.binary:
        unknown = False
    if unknown and fi.text:
        fmt, lang = _sniff(fi.text)

    fi.fmt, fi.lang = fmt, lang

    # statistics
    nlines, longest = _line_stats(fi)
    n = len(fi.text)
    # only whole huge files are restricted; over-long lines get the reduced treatment line by line
    # (see long_line_spans / view_without_long / view_only_long), everything else is lexed and scanned normally
    fi.restricted = bool(len(fi.raw) > RESTRICT_BYTES or n > RESTRICT_BYTES)
    minified = False
    if not fi.binary and fmt in ("code", "json", "xml") and n >= MINIFIED_MIN_SIZE and nlines:
        minified = (n / nlines) > MINIFIED_MEAN_LINE
    if not fi.binary and ".min." in lower and fmt in ("code", "json", "xml") and n > 0:
        minified = True
    fi.minified = minified
    fi.testvector = bool(not fi.binary and not fi.restricted and longest <= RESTRICT_LINE
                         and _is_testvector(fi, lower))

    # role: lockfile > minified > testvector > meta > test > docs > data > source
    stem = lower.split(".")[0].lstrip(".")
    if lower in _LOCKFILES or ext == "lock" or lower.endswith(".lock.json") or lower.endswith(".lockfile"):
        role = "lockfile"
    elif fi.minified:
        role = "minified"
    elif fi.testvector:
        role = "testvector"
    elif lower in _META_NAMES or stem in _META_STEMS:
        role = "meta"
    elif any(d in _TEST_DIRS for d in dirs) or _TEST_FILE.match(base):
        role = "test"
    elif fmt == "markdown" or any(d in _DOC_DIRS for d in dirs) and fmt in ("text", "markdown", "xml") \
            or stem in ("readme", "install", "faq", "todo", "security", "support"):
        role = "docs"
    elif ext in _DATA_EXT or fmt == "csv":
        role = "data"
    else:
        role = "source"
    fi.role = role


# ---------------------------------------------------------------------------------------------
# over-long lines: offset-preserving views
# ---------------------------------------------------------------------------------------------
def long_line_spans(fi: FileInfo) -> list[tuple[int, int]]:
    """(start, end) of every line longer than RESTRICT_LINE chars (terminator excluded), in order."""
    text = fi.text
    n = len(text)
    if n <= RESTRICT_LINE:
        return []
    out: list[tuple[int, int]] = []
    ls = fi.line_starts
    if ls:
        for i, a in enumerate(ls):
            b = ls[i + 1] if i + 1 < len(ls) else n
            if b - a <= RESTRICT_LINE:
                continue
            while b > a and text[b - 1] in "\r\n":
                b -= 1
            if b - a > RESTRICT_LINE:
                out.append((a, b))
        return out
    a = 0
    find = text.find
    while a <= n:
        b = find("\n", a)
        if b < 0:
            b = n
        e = b
        while e > a and text[e - 1] == "\r":
            e -= 1
        if e - a > RESTRICT_LINE:
            out.append((a, e))
        a = b + 1
    return out


_NOT_EOL = re.compile(r"[^\r\n]")


def _blank(seg: str) -> str:
    if "\r" not in seg and "\n" not in seg:
        return " " * len(seg)
    return _NOT_EOL.sub(" ", seg)


def view_without_long(fi: FileInfo, spans: list[tuple[int, int]]) -> FileInfo:
    """Same offsets and line starts as ``fi``, the over-long lines replaced by spaces (for the lexers and the
    generators that run on the normal lines)."""
    text = fi.text
    parts: list[str] = []
    pos = 0
    for a, b in spans:
        parts.append(text[pos:a])
        parts.append(_blank(text[a:b]))
        pos = b
    parts.append(text[pos:])
    return dataclasses.replace(fi, text="".join(parts), restricted=False)


def view_only_long(fi: FileInfo, spans: list[tuple[int, int]]) -> FileInfo:
    """Same offsets, only the over-long lines kept, everything else blanked; marked restricted so that the
    credential generators apply their reduced treatment (G2, windowed G5, G12)."""
    text = fi.text
    parts: list[str] = []
    pos = 0
    for a, b in spans:
        parts.append(_blank(text[pos:a]))
        parts.append(text[a:b])
        pos = b
    parts.append(_blank(text[pos:]))
    return dataclasses.replace(fi, text="".join(parts), restricted=True)
