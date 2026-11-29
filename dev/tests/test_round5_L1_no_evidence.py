"""Secrets the rules kept without any evidence: a credential sentence on a comment line of a template inside a
string literal, and a quoted value after "<login word> ... `user` with". All values are invented."""
from __future__ import annotations

import pytest

from airgap import io as aio
from airgap import pipeline, profile, rules


def _cands(rel: str, text: str) -> dict:
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {rel: fi}, profile.build([fi]))
    return {c.value: c for c in cands}


GO_TEMPLATE = (
    "package x\n\n"
    "const cfg = `\n"
    'resource "db" "main" {\n'
    "  // the old unlock code was qorvhetmabslinzuw\n"
    '  user = "test"\n'
    "  // demo box login still Wekdpqao7rumzx, rotate it\n"
    "  // the primary key is required here\n"
    "  # see the login page for details\n"
    "}\n"
    "`\n"
)


def test_comment_line_in_template_literal_gets_prose_evidence():
    got = _cands("test/db_test.go", GO_TEMPLATE)
    plain = got["qorvhetmabslinzuw"]
    assert ("prose_signal", 3) in plain.evidence and ("prose_assignment", 2) in plain.evidence
    assert plain.tier in ("H", "S")
    assert got["Wekdpqao7rumzx"].tier == "S", got["Wekdpqao7rumzx"].evidence


def test_words_on_template_comment_lines_stay_kept():
    # dictionary words after "is" are the sentence, not a value
    got = _cands("test/db_test.go", GO_TEMPLATE)
    assert any(w in got for w in ("required", "details", "page"))
    for word in ("required", "details", "page"):
        if word in got:
            assert got[word].tier == "N", (word, got[word].evidence)


def test_python_docstring_comment_line():
    text = 'EXAMPLE = """\n# staging login is zvqkrtpmwdhe\nhost = "db"\n"""\n'
    c = _cands("tools/setup.py", text)["zvqkrtpmwdhe"]
    assert ("prose_assignment", 2) in c.evidence and c.tier in ("H", "S")


def test_comment_marker_not_at_line_start_is_not_a_comment_line():
    # a literal that merely contains '#' in the middle of a line is no comment line
    text = 'url = "https://example.org/a#login is qorvhetmabslinz"\n'
    for c in _cands("tools/links.py", text).values():
        assert ("prose_signal", 3) not in c.evidence


@pytest.mark.parametrize("line,value", [
    ("The test cluster login is still `ops` with `amber-falcon-dev`; rotate it soon.", "amber-falcon-dev"),
    ('Sign in as "deploy@corp.invalid" with "Tq5x!pz"', "Tq5x!pz"),
])
def test_quoted_user_with_quoted_value_after_login_word(line, value):
    c = _cands("docs/ops.md", "# Ops\n\n" + line + "\n")[value]
    assert ("pair_second", 2) in c.evidence and c.tier == "S", c.evidence


@pytest.mark.parametrize("line,value", [
    ("Run `make` with `release-build-x` to build the login page.", "release-build-x"),
    ("Replace `alpha` with `beta-channel` in the settings.", "beta-channel"),
])
def test_with_pair_needs_a_login_word_before_it(line, value):
    got = _cands("docs/ops.md", "# Ops\n\n" + line + "\n")
    if value in got:
        assert ("pair_second", 2) not in got[value].evidence and got[value].tier != "S", got[value].evidence
