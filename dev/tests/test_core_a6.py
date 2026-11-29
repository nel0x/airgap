"""Audit A6 (repeat masks of a value in the same file) is limited for unconfirmed values in code. Invented values."""
from __future__ import annotations

import pytest

from airgap import audit, io as aio, pipeline, restore, surrogates
from airgap.model import MaskSpan

VAL = "Tk4mW9qZ"          # 8 chars: long enough for A6 to match inside a longer identifier
TEXT = (f'API_SECRET = "{VAL}"\n'
        f'other = "{VAL}"\n'
        f"# old value {VAL} rotated\n"
        f"handler_{VAL}_cb = 1\n")


def _file(fmt="code", rel="svc.py", with_tokens=True):
    fi = aio.make_fileinfo(rel, TEXT.encode())
    fi.fmt = fmt
    if with_tokens:
        i1 = TEXT.index(VAL)                                   # literal 1 content
        i2 = TEXT.index(VAL, i1 + 1)                           # literal 2 content
        c0 = TEXT.index("# old")
        c1 = TEXT.index("\n", c0)
        toks = [(i1, i1 + len(VAL)), (i2, i2 + len(VAL)), (c0 + 1, c1)]
        fi.token_spans = sorted(toks)
    return fi


def _occurrences():
    out, i = [], TEXT.find(VAL)
    while i >= 0:
        out.append(i)
        i = TEXT.find(VAL, i + 1)
    return out          # literal 1, literal 2, comment, identifier


def _run(fi, confirmed):
    first = _occurrences()[0]
    sp = MaskSpan(fi.rel, first, first + len(VAL), VAL, kind="credential", quote='"', confirmed=confirmed)
    outputs, mapping = audit.apply([fi], {fi.rel: [sp]}, surrogates.Factory([fi], seed="a6"))
    out = outputs[fi.rel].decode()
    lines = out.split("\n")
    m = restore.Matcher(mapping)
    assert aio.encode(m.sub(aio.decode(outputs[fi.rel]), mapping)[0]) == fi.raw
    return lines


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("GATEWAY_A6_LIMIT", raising=False)
    monkeypatch.delenv("GATEWAY_A6_UNCONFIRMED", raising=False)
    monkeypatch.delenv("GATEWAY_PLACEHOLDER", raising=False)


def test_unconfirmed_in_code_only_inside_tokens(monkeypatch):
    monkeypatch.setenv("GATEWAY_A6_UNCONFIRMED", "tokens")     # the default repeats no unconfirmed value
    lines = _run(_file(), confirmed=False)
    assert VAL not in lines[0]          # the original span always stays masked
    assert VAL not in lines[1]          # another literal
    assert VAL not in lines[2]          # a comment
    assert VAL in lines[3]              # inside a longer identifier: left alone


def test_confirmed_in_code_everywhere():
    lines = _run(_file(), confirmed=True)
    assert all(VAL not in ln for ln in lines)


def test_non_code_and_tokenless_keep_old_behaviour(monkeypatch):
    monkeypatch.setenv("GATEWAY_A6_UNCONFIRMED", "tokens")
    for fi in (_file(fmt="text", rel="notes.txt"), _file(with_tokens=False)):
        lines = _run(fi, confirmed=False)
        assert all(VAL not in ln for ln in lines), fi.rel


def test_ablation_switch(monkeypatch):
    monkeypatch.setenv("GATEWAY_A6_LIMIT", "0")
    lines = _run(_file(), confirmed=False)
    assert all(VAL not in ln for ln in lines)


def test_gather_fills_token_spans():
    fi = aio.make_fileinfo("svc.py", TEXT.encode())
    failed = set()
    pipeline.gather([fi], failed)
    assert not failed
    assert fi.token_spans == sorted(fi.token_spans) and fi.token_spans
    first = _occurrences()[0]
    assert any(a <= first and first + len(VAL) <= b for a, b in fi.token_spans)


def test_normalize_keeps_confirmed_when_merging():
    from airgap import spans
    fi = _file()
    first = _occurrences()[0]
    a = MaskSpan(fi.rel, first, first + 6, VAL[:6], confirmed=False)
    b = MaskSpan(fi.rel, first + 2, first + 8, VAL[2:], confirmed=True)
    inner = MaskSpan(fi.rel, first + 1, first + 3, VAL[1:3], confirmed=True)
    (m,) = spans.normalize([a, b], {fi.rel: fi})[fi.rel]
    assert m.confirmed and m.value == VAL
    (m2,) = spans.normalize([MaskSpan(fi.rel, first, first + 8, VAL, confirmed=False), inner],
                            {fi.rel: fi})[fi.rel]
    assert m2.confirmed


def test_js_template_substitution_is_not_string():
    text = "const m = `disallowed ${a.payload.type} xy Vb7Qk2Lm`;\n"
    regs = [(a, b) for a, b, k in audit.js_regions(text) if k == "str"]
    p = text.index("payload")
    assert not any(a <= p and p + 7 <= b for a, b in regs)          # inside ${...}: code
    q = text.index("Vb7Qk2Lm")
    assert any(a <= q and q + 8 <= b for a, b in regs)              # template text: string


def test_name_like_confirmed_value_is_not_repeated_into_identifiers():
    """A confirmed value that reads like a name is repeated in literals and comments, not in code."""
    val = "kelvaroKey"          # name-like but not a dictionary word (a plain word is not repeated at all)
    text = (f'SETTINGS = {{"signer": "{val}"}}\n'
            f"self.{val} = load()\n"
            f"# rotate {val} monthly\n")
    fi = aio.make_fileinfo("svc.py", text.encode())
    fi.fmt = "code"
    i1 = text.index(val)
    c0 = text.index("# rotate")
    fi.token_spans = sorted([(i1, i1 + len(val)), (c0 + 1, len(text) - 1)])
    sp = MaskSpan(fi.rel, i1, i1 + len(val), val, kind="credential", quote='"', confirmed=True)
    outputs, _ = audit.apply([fi], {fi.rel: [sp]}, surrogates.Factory([fi], seed="a6"))
    lines = outputs[fi.rel].decode().split("\n")
    assert val not in lines[0] and val not in lines[2]
    assert lines[1] == f"self.{val} = load()"
