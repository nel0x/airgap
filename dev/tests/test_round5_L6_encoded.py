"""Round 5 (L6): short values written encoded on purpose. A string spelled as decimal character codes, or a
handful of random letters stored as base64, is a hidden password; byte tables in hex, encoded words and
counting runs stay as they were. All values and names are invented; none comes from bench/dev."""
from __future__ import annotations

from pathlib import Path

import pytest

from airgap import io, pipeline, profile, rules
from test_rules_util import b64


def _encoded(tmp_path: Path, rel: str, text: str) -> list:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    files = io.read_repo(tmp_path)
    cands = pipeline.gather(files)
    rules.classify(cands, {f.rel: f for f in files}, profile.build(files))
    return [c for c in cands if c.encoding or c.features.get("decoded_enc")]


def _codes(s: str, fmt: str = "{}") -> str:
    return ", ".join(fmt.format(ord(ch)) for ch in s)


@pytest.mark.parametrize("rel,line", [
    ("app/settings.py", "door_word = bytes([{}]).decode()\n"),
    ("web/client.js", "const partnerCode = String.fromCharCode({});\n"),
    ("cmd/main.go", "Password: string([]byte{{{}}}),\n"),
])
def test_word_spelled_as_decimal_char_codes_is_masked(tmp_path, rel, line):
    cs = _encoded(tmp_path, rel, line.format(_codes("qzvkrmwhd")))
    assert cs and all(c.tier == "S" for c in cs), [(c.value, c.evidence) for c in cs]


def test_hex_byte_table_with_letter_codes_is_not_masked_by_this_rule(tmp_path):
    cs = _encoded(tmp_path, "src/table.c", "static const unsigned char T[] = {%s};\n" % _codes("qzvkrmwh", "0x{:02x}"))
    assert cs and all(c.tier != "S" for c in cs), [(c.value, c.evidence) for c in cs]
    assert not any(r == "decoded_noise" for c in cs for r, _ in c.evidence)


def test_counting_run_of_char_codes_is_not_masked(tmp_path):
    cs = _encoded(tmp_path, "src/alpha.py", "LETTERS = [%s]\n" % _codes("abcdefgh"))
    assert cs and all(c.tier != "S" for c in cs), [(c.value, c.evidence) for c in cs]


def test_base64_of_random_letters_under_neutral_name_is_masked(tmp_path):
    v = b64("wkzqpvtrh")
    cs = [c for c in _encoded(tmp_path, "conf/app.json", '{"plugin_blob": "%s"}\n' % v) if c.value == v]
    assert cs and cs[0].tier == "S", [(c.value, c.evidence) for c in cs]


@pytest.mark.parametrize("plain", ["forestgarden", "loadbalancer"])
def test_base64_of_readable_word_is_not_masked_by_this_rule(tmp_path, plain):
    v = b64(plain)
    cs = [c for c in _encoded(tmp_path, "conf/app.json", '{"plugin_blob": "%s"}\n' % v) if c.value == v]
    assert cs and all(not any(r == "decoded_noise" for r, _ in c.evidence) for c in cs), [(c.value, c.evidence) for c in cs]
