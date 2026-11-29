"""Round 5 / D1: audit A6 repeats only confirmed, specific masks; a public host of a login@host:path remote is not masked.
All values are invented."""
from __future__ import annotations

import pytest

from airgap import audit, decide, io as aio, restore, surrogates
from airgap.model import Candidate, MaskSpan

GUESS = "orbit.lantern.pebble"      # a value masked fail-closed (no verdict)
TEXT = (f"1. Sign in with `ops` / `{GUESS}`.\n"
        f"2. The same `{GUESS}` also opens the backup box.\n")


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("GATEWAY_A6_LIMIT", raising=False)
    monkeypatch.delenv("GATEWAY_A6_UNCONFIRMED", raising=False)
    monkeypatch.delenv("GATEWAY_A6_SPECIFIC", raising=False)
    monkeypatch.delenv("GATEWAY_PLACEHOLDER", raising=False)


def _apply(confirmed: bool) -> list[str]:
    fi = aio.make_fileinfo("notes/runbook.md", TEXT.encode())
    first = TEXT.index(GUESS)
    sp = MaskSpan(fi.rel, first, first + len(GUESS), GUESS, kind="credential", confirmed=confirmed)
    outputs, mapping = audit.apply([fi], {fi.rel: [sp]}, surrogates.Factory([fi], seed="d1"))
    out = aio.decode(outputs[fi.rel])
    assert aio.encode(restore.Matcher(mapping).sub(out, mapping)[0]) == fi.raw
    return out.split("\n")


def test_unconfirmed_mask_is_not_repeated():
    lines = _apply(confirmed=False)
    assert GUESS not in lines[0]               # the fail-closed mask itself stays
    assert lines[1] == TEXT.split("\n")[1]     # its further occurrence is left alone


def test_confirmed_mask_is_still_repeated():
    lines = _apply(confirmed=True)
    assert GUESS not in lines[0] and GUESS not in lines[1]


def test_switch_restores_the_earlier_repeat(monkeypatch):
    monkeypatch.setenv("GATEWAY_A6_UNCONFIRMED", "tokens")
    lines = _apply(confirmed=False)
    assert GUESS not in lines[0] and GUESS not in lines[1]


def _remote_spans(text: str, value: str) -> list[MaskSpan]:
    fi = aio.make_fileinfo("tests/test_scm.py", text.encode())
    s = text.index(value)
    c = Candidate(file=fi.rel, start=s, end=s + len(value), value=value, kind="email", line=1,
                  line_text=text.split("\n")[0])
    c.verdict, c.verdict_source = "SECRET", "rule"
    return decide._spans_for(c, {fi.rel: fi})


@pytest.mark.parametrize("value", ["deploy@bitbucket.org", "ci@gitlab.com"])
def test_remote_on_a_public_code_host_is_not_masked(value):
    text = f"assert url == 'ssh://{value}:acme-labs/widget.git'\n"
    assert _remote_spans(text, value) == []


def test_remote_on_an_own_host_still_masks_the_host():
    value = "deploy@build.quillmoor-ops.net"
    text = f"assert url == '{value}:acme-labs/widget.git'\n"
    (sp,) = _remote_spans(text, value)
    assert sp.value == "build.quillmoor-ops.net" and sp.kind == "host"


@pytest.mark.parametrize("plain", ["garden", "yellow", "k9Qz"])
def test_plain_value_is_not_repeated(plain):
    """A dictionary word or a value shorter than 6 characters further down the file is that word again."""
    text = f"key = '{plain}'\ncall {plain} here\n"
    fi = aio.make_fileinfo("notes/setup.txt", text.encode())
    s = text.index(plain)
    sp = MaskSpan(fi.rel, s, s + len(plain), plain, kind="credential", confirmed=True)
    outputs, _ = audit.apply([fi], {fi.rel: [sp]}, surrogates.Factory([fi], seed="d1"))
    lines = aio.decode(outputs[fi.rel]).split("\n")
    assert plain not in lines[0] and lines[1] == f"call {plain} here"


def test_plain_value_switch(monkeypatch):
    monkeypatch.setenv("GATEWAY_A6_SPECIFIC", "off")
    text = "key = 'garden'\ncall garden here\n"
    fi = aio.make_fileinfo("notes/setup.txt", text.encode())
    s = text.index("garden")
    sp = MaskSpan(fi.rel, s, s + 6, "garden", kind="credential", confirmed=True)
    outputs, _ = audit.apply([fi], {fi.rel: [sp]}, surrogates.Factory([fi], seed="d1"))
    assert "garden" not in aio.decode(outputs[fi.rel])
