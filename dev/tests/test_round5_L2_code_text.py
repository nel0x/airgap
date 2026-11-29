"""Key material written as a comma list of short groups, and random tokens dressed as UUIDs with case flipped
inside a group. All values are invented."""
from __future__ import annotations

from test_core_locality import _mask

HEX_LIST = "4f, 0a, c7e, 19, b, 82, d3, 6b0, e5, 2c, 9, a1d, 70,"
B36_LIST = "3kq9, 8ztn, 5w2x, 1pv7, 6hd0, 9rm4, 2jx8, 7cf1"
B36_SANDWICH = "4q7t, 8k2w, 1v9p, 6j3c, 3r5b, 9n1g, 2z8f, 5y4l"


def _same_lines(text: str, out: str) -> None:
    assert out.count("\n") == text.count("\n")


def test_hex_group_list_after_a_byte_array_opener_is_masked():
    text = f"func seed() []byte {{\n\treturn []byte{{{HEX_LIST}\n\t\t11, 22}}\n}}\n"
    out = _mask("internal/seed.go", text)
    _same_lines(text, out)
    assert HEX_LIST not in out
    assert "return []byte{" in out


def test_hex_dump_without_a_digit_led_group_is_masked():
    lst = "ab, c7, 51, e0, d4c, 93, fa, b2, c8, 406, e1, b9, d3,"
    text = f"// TODO rotate: {lst}\nfunc run() {{}}\n"
    out = _mask("cmd/rot.go", text)
    _same_lines(text, out)
    assert lst not in out and out.startswith("// TODO rotate: ")


def test_group_list_in_a_comment_is_masked():
    text = f"// old door code: {B36_LIST}\nfunc run() {{}}\n"
    out = _mask("cmd/run.go", text)
    _same_lines(text, out)
    assert B36_LIST not in out and out.startswith("// old door code: ")


def test_digit_letter_digit_groups_with_assorted_letters_are_masked():
    text = f'const pin = "{B36_SANDWICH}"\n'
    out = _mask("src/pin.js", text)
    assert B36_SANDWICH not in out and out.startswith('const pin = "')


def test_byte_tables_and_names_and_unit_lists_are_kept():
    text = ("var t = []byte{0x1f, 0x8b, 0x08, 0x00, 0x2c, 0xa4, 0x7e, 0x11}\n"
            "int r1, r2, r3, c1, c2, c3, x0;\n"
            "sizes = [16x16, 32x32, 48x48, 64x64, 128x128, 256x256]\n"
            "retention: [1h30m, 2h15m, 6h, 12h, 1d, 7d, 30d]\n"
            "margins: 0, 4px, 8px, 1em, 2em, 12px, 0\n"
            "codes: AB12, CD34, EF00, GH9K, PQRS, TU01\n")
    out = _mask("src/table.go", text)
    assert out == text


def test_case_flipped_uuid_is_masked_and_plain_uuids_are_kept():
    tok = "Ab3dE9f0-1cA2-bB4e-9Fd0-aE12bC34dE56"
    text = (f'client.SetAuthToken("{tok}")\n'
            'id = "3f2a9c1e-7b4d-4e8a-9c0f-1a2b3c4d5e6f"\n'
            )
    out = _mask("docs/client.md", text)
    assert tok not in out and 'client.SetAuthToken("' in out
    assert "3f2a9c1e-7b4d-4e8a-9c0f-1a2b3c4d5e6f" in out


def test_guid_with_one_case_per_group_stays_structure():
    # registry GUIDs written by hand mix case between groups, never inside one
    text = 'public static readonly Guid IID_IStore = new Guid("7A1C3E2B-0D4F-11cf-B5A2-00C04F8E3D21");\n'
    assert _mask("src/Native.cs", text) == text
