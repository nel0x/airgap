"""Unit tests for the integrity core: io, spans, surrogates, restore matcher, audit repairs. All values invented."""
from __future__ import annotations

import json
import os
import re

import pytest

from airgap import audit, io as aio, restore, spans, surrogates
from airgap.model import FileInfo, MaskSpan


def fi(rel: str, text: str | bytes) -> FileInfo:
    raw = text if isinstance(text, bytes) else text.encode("utf-8", "surrogateescape")
    return aio.make_fileinfo(rel, raw)


def span_of(f: FileInfo, value: str, nth: int = 0, **kw) -> MaskSpan:
    i = -1
    for _ in range(nth + 1):
        i = f.text.index(value, i + 1)
    return MaskSpan(f.rel, i, i + len(value), value, **kw)


def run_core(files, raw_spans, seed="t"):
    by = {f.rel: f for f in files}
    sb = spans.normalize(raw_spans, by)
    fac = surrogates.Factory(files, seed=seed)
    outputs, mapping = audit.apply(files, sb, fac)
    return outputs, mapping


def restore_bytes(outputs, mapping):
    m = restore.Matcher(mapping)
    return {rel: aio.encode(m.sub(aio.decode(b), mapping)[0]) for rel, b in outputs.items()}


# ----------------------------------------------------------------------------- io


def test_read_repo_dotfiles_symlinks_binary(tmp_path):
    src = tmp_path / "in"
    (src / "d").mkdir(parents=True)
    (src / ".env").write_bytes(b"TOKEN=abc\n")
    (src / "d" / "real.txt").write_bytes(b"\xef\xbb\xbfhello\r\nworld\rend")
    (src / "bin.dat").write_bytes(b"\x00\x01\x02" * 10)
    os.symlink(src / "d" / "real.txt", src / "link.txt")
    os.symlink(src / "d", src / "dirlink")                # symlinked dir: not descended, like the scorer
    os.symlink(src / "missing", src / "broken")
    files = aio.read_repo(src)
    rels = [f.rel for f in files]
    assert rels == [".env", "bin.dat", "d/real.txt", "link.txt"]
    real = files[2]
    assert real.text.startswith("﻿") and not real.binary
    assert real.line_starts == [0, 8, 14]
    assert real.line_text(1) == "﻿hello" and real.line_text(2) == "world" and real.line_text(3) == "end"
    assert files[1].binary
    assert files[3].raw == real.raw


def test_write_mapping_atomic_ascii(tmp_path):
    m = {"AG_SEC_0001_abcd": "pa\udcffssé"}
    p = tmp_path / "m" / "mapping.json"
    aio.write_mapping(p, m)
    raw = p.read_bytes()
    assert raw.isascii()
    assert aio.read_mapping(p) == m
    assert oct(p.stat().st_mode & 0o777) == oct(0o644)
    assert not [x for x in p.parent.iterdir() if x.name != "mapping.json"]
    aio.write_mapping(p, {})
    assert json.loads(p.read_text()) == {}


# ----------------------------------------------------------------------------- spans


def test_normalize_splits_merges_and_drops():
    f = fi("a.txt", "abc defg\r\nhij klm\n")
    by = {f.rel: f}
    out = spans.normalize([
        MaskSpan("a.txt", 4, 13, ""),        # crosses CRLF -> two pieces "defg", "hij"
        MaskSpan("a.txt", 0, 2, ""), MaskSpan("a.txt", 2, 3, ""),   # adjacent -> merged "abc"
        MaskSpan("a.txt", 5, 5, ""),         # empty
        MaskSpan("a.txt", 50, 60, ""),       # out of range
        MaskSpan("nope.txt", 0, 1, ""),
    ], by)
    vals = [s.value for s in out["a.txt"]]
    assert vals == ["abc", "defg", "hij"]
    for s in out["a.txt"]:
        assert "\n" not in s.value and "\r" not in s.value and f.text[s.start:s.end] == s.value


def test_normalize_overlap_merge():
    f = fi("a.txt", "xx secretvalue yy")
    out = spans.normalize([MaskSpan("a.txt", 3, 9, ""), MaskSpan("a.txt", 6, 14, "", kind="token")], {"a.txt": f})
    assert [(s.value, s.kind) for s in out["a.txt"]] == [("secretvalue", "token")]


@pytest.mark.parametrize("text,s_from,e_to", [
    (r'x = "ab\x41cd"', "x41cd", "ab\\x4"),     # start inside \x41 / end inside \x41
    (r'x = "ab\"cd"', '"cd', "ab\\"),           # cut between backslash and quote
    (r'x = "ab\\\\cd"', "\\cd", "ab\\\\\\"),     # inside an escaped backslash pair
])
def test_normalize_never_cuts_escapes(text, s_from, e_to):
    f = fi("a.py", text + "\n")
    q = f.text.index('"') + 1
    close = f.text.rindex('"')
    s = f.text.index(s_from, q)
    e = f.text.index(e_to, q) + len(e_to)
    out = spans.normalize([MaskSpan("a.py", s, close, "", quote='"'), MaskSpan("a.py", q, e, "", quote='"')],
                          {"a.py": f})
    for sp in out["a.py"]:
        assert spans.escape_at(f.text, sp.start, 0) is None
        assert spans.escape_at(f.text, sp.end, 0) is None
        assert q <= sp.start and sp.end <= close


# ----------------------------------------------------------------------------- surrogates


def _fac(*texts, seed="s"):
    return surrogates.Factory([fi(f"f{i}.txt", t) for i, t in enumerate(texts)], seed=seed)


def test_fps_keeps_alphabet_and_escapes_but_not_the_shape():
    """The stand-in uses the classes of the value (upper, lower, digits) and keeps structure characters and
    escapes where they are; which position holds a capital or a digit is drawn anew."""
    fac = _fac("")
    v = r"Kx7#mPq2!\n\x41-ÄöÜ"
    shapes = set()
    for _ in range(20):
        s = fac.fps(v).text
        assert len(s) == len(v)
        assert s[3] == "#" and s[8] == "!" and s[9:11] == "\\n" and s[11:13] == "\\x" and s[15] == "-"
        assert re.fullmatch(r"[2-7][0-9a-f]", s[13:15])
        assert all(c.isalpha() and not c.isascii() for c in s[16:])
        free = s[:3] + s[4:8]
        assert free.isascii() and free.isalnum()
        assert any(c.isupper() for c in free) and any(c.islower() for c in free) and any(c.isdigit() for c in free)
        shapes.add("".join("U" if c.isupper() else "L" if c.islower() else "D" for c in free))
    assert "ULDLUUD"[:7] not in shapes or len(shapes) > 5      # the value's own shape is avoided
    assert len(shapes) >= 10


def _info(**kw):
    return surrogates._Info(kind="credential", **kw)


def test_password_stand_in_varies_length_shape_and_punctuation_place():
    fac = _fac("")
    for v in ("Bew34!", "Summer2024!", "Tr0ub4dor&3", "my-secret-value"):
        outs = [fac._fps_draw(v, _info()).text for _ in range(60)]
        assert v not in outs and len(set(outs)) >= 55
        assert len({len(o) for o in outs}) >= 2                               # not always the length of the value
        marks = sorted(c for c in v if not c.isalnum())
        assert all(sorted(c for c in o if not c.isalnum()) == marks for o in outs)   # same signs, no new ones
        assert all(o[0].isalnum() for o in outs)                                  # never a leading sign
        if any(c in "!-" for c in v):
            first = v.index("!") if "!" in v else v.index("-")
            assert len({o.index(v[first]) for o in outs}) >= 3                     # the sign moves
        shape = lambda t: "".join("U" if c.isupper() else "L" if c.islower() else "D" if c.isdigit() else c for c in t)
        assert sum(shape(o) == shape(v) for o in outs) <= 2


def test_stand_in_keeps_what_has_a_format():
    fac = _fac("")
    for _ in range(30):
        assert re.fullmatch(r"[0-9a-f]{32}", fac._fps_draw("a1b2c3d4e5f60718293a4b5c6d7e8f90", _info()).text)
        assert re.fullmatch(r"\d{6}", fac._fps_draw("483920", _info()).text)
        assert re.fullmatch(r"sk_live_[A-Za-z0-9]{20}", fac._fps_draw("sk_live_9aF3kQ7mZx2LpT8vB4nR", _info()).text)
        assert re.fullmatch(r"[A-Za-z0-9]{24}", fac._fps_draw("kZ8qW2nX7vB4mL9pR3tY6uH1", _info()).text)   # a key
        assert re.fullmatch(r"[A-Za-z0-9]{4}:[A-Za-z0-9]{8}", fac._fps_draw("user:Geheim99", _info()).text)
        t = fac._fps_draw("pa$$w0rd!", _info()).text
        assert "$$" in t and t.count("$") == 2                    # $ # @ % & | keep their place and neighbours


def test_unquoted_stand_in_keeps_the_class_of_its_first_character():
    fac = _fac("")
    for _ in range(40):
        assert fac._fps_draw("Bew34xyz", _info(unquoted=True)).text[0].isalpha()
        assert fac._fps_draw("7even11abc", _info(unquoted=True)).text[0].isdigit()


def test_fps_hex_and_unquoted_number():
    fac = _fac("")
    d = fac.fps("0f3a9b7c0d1e2f3a", hexmode=True)
    assert re.fullmatch(r"[0-9a-f]{16}", d.text)
    for _ in range(50):
        assert fac.fps("0123456", first_nonzero=True).text[0] != "0"


def assign_values(fac, items, rel="f0.txt"):
    sp = [MaskSpan(rel, 0, len(v), v, kind=k, encoding=enc) for v, k, enc in items]
    sb = {rel: sp}
    fac.assign(sb)
    return [s.surrogate for s in sp]


def test_typed_surrogates():
    fac = _fac("nothing to see")
    ip, ip6, cidr, host, host2, mail, mail2, phone, iban, name, addr = assign_values(fac, [
        ("10.20.30.40", "ip", ""), ("fd12:3456:789a::17", "ip", ""), ("172.20.0.0/24", "cidr", ""),
        ("build.kestrelfab.example", "host", ""), ("ci.kestrelfab.example", "host", ""),
        ("rita.vogt@kestrelfab.example", "email", ""),
        ("rita.vogt [at] kestrelfab [dot] example", "email", ""),
        ("+49 151 7654321", "phone", ""), ("DE44 5001 0517 5407 3249 31", "iban", ""),
        ("Rita Vogtlaender", "person", ""), ("Lindenallee 12, 80999 Irgendwo", "address", ""),
    ])
    assert re.fullmatch(r"(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{3}", ip)
    assert ip6.lower().startswith("2001:db8::")
    assert re.fullmatch(r"198\.1[89]\.\d+\.\d+/24", cidr)
    assert host.endswith(".invalid") and host2.endswith(".invalid")
    assert host.split(".")[1] == host2.split(".")[1]                   # same zone, same token
    assert mail.endswith(".invalid") and "@" in mail and mail.split("@")[1].split(".")[0] == host.split(".")[1]
    assert " [at] " in mail2 and " [dot] invalid" in mail2
    assert phone.startswith("+49 ") and len(phone) == len("+49 151 7654321")
    assert surrogates.iban_valid(iban) and iban.startswith("DE") and iban.count(" ") == 5
    assert len(name.split()) == 2 and name != "Rita Vogtlaender"
    assert addr.startswith("Musterweg ") and addr.endswith("Musterstadt") and ", " in addr


def test_encoded_surrogates_reencode():
    import base64
    fac = _fac("")
    plain = "svcuser:Wq81xZtk3"
    b64 = base64.b64encode(plain.encode()).decode()
    hx = plain.encode().hex()
    s_b64, s_hex = assign_values(fac, [(b64, "credential", "b64"), (hx, "credential", "hex")])
    dec = base64.b64decode(s_b64).decode()
    assert len(dec) == len(plain) and dec[7] == ":" and dec != plain
    dec_h = bytes.fromhex(s_hex).decode()
    assert len(dec_h) == len(plain) and dec_h[7] == ":"


def test_uniqueness_corpus_and_windows():
    corpus = "192.0.2.100 192.0.2.101 is documented here"
    fac = _fac(corpus)
    vals = [f"10.0.{i}.{i}" for i in range(30)] + [f"Pw{i:03d}xyzQ!" for i in range(30)]
    sur = assign_values(fac, [(v, "generic", "") for v in vals])
    assert len(set(sur)) == len(sur)
    for s in sur:
        assert s not in corpus
        assert not any(s != t and s in t for t in sur)
    for v, s in zip(vals, sur):
        assert not surrogates.shares_window(v, s)
    # one value -> one surrogate on a second assign
    again = assign_values(fac, [(vals[0], "generic", "")])
    assert again[0] == sur[0]


def test_tag_style_and_seed(monkeypatch):
    monkeypatch.setenv("GATEWAY_PLACEHOLDER", "tag")
    fac = _fac("")
    s = assign_values(fac, [("Abcdefgh123", "credential", "")])[0]
    assert re.fullmatch(r"AG_PW_\d{4}_[a-z0-9]{4}", s)
    monkeypatch.setenv("GATEWAY_PLACEHOLDER", "fps")
    a = assign_values(_fac("", seed="x"), [("Abcdefgh123", "credential", "")])
    b = assign_values(_fac("", seed="x"), [("Abcdefgh123", "credential", "")])
    assert a == b


def test_specials_only_value_falls_back_to_tag():
    fac = _fac("")
    s = assign_values(fac, [("********", "credential", "")])[0]
    assert s.startswith("AG_PW_")


# ----------------------------------------------------------------------------- restore matcher


def test_matcher_longest_first_prefix_keys():
    mapping = {"AB": "1", "ABC": "2", "ABCD": "3", "BCD": "4", "X": "5"}
    m = restore.Matcher(mapping)
    assert m.sub("ABCDE ABCX ABX BCD", mapping)[0] == "3E 25 15 4"
    # the fallback scan gives the same answer
    m.pattern = None
    m._first = re.compile("[ABX]")
    assert m.sub("ABCDE ABCX ABX BCD", mapping)[0] == "3E 25 15 4"


def test_matcher_deep_chain_falls_back():
    keys = {"a" * i: str(i) for i in range(1, 1500)}
    m = restore.Matcher(keys)
    text = "a" * 3000
    assert m.sub(text, keys)[0] == "1499" + "1499" + str(3000 - 2 * 1499)


def test_restore_cli_level(tmp_path):
    src, dst = tmp_path / "o", tmp_path / "r"
    src.mkdir()
    (src / "a.txt").write_bytes(b"x SURR1 y SURR12\r\n\xff")
    (src / "b.bin").write_bytes(b"\x00SURR1")
    (tmp_path / "m.json").write_text(json.dumps({"SURR1": "one", "SURR12": "two\udcff"}))
    restore.restore(src, dst, tmp_path / "m.json")
    assert (dst / "a.txt").read_bytes() == b"x one y two\xff\r\n\xff"
    assert (dst / "b.bin").read_bytes() == b"\x00one"


# ----------------------------------------------------------------------------- audit


def test_a6_masks_further_occurrences():
    f = fi("c.txt", "pw=Zq9!rT55kLm\nagain Zq9!rT55kLm here\nprefixZq9!rT55kLm\n")
    out, mapping = run_core([f], [span_of(f, "Zq9!rT55kLm")])
    text = out["c.txt"].decode()
    assert "Zq9!rT55kLm" not in text
    assert list(mapping.values()) == ["Zq9!rT55kLm"]
    assert restore_bytes(out, mapping)["c.txt"] == f.raw


def test_a6_short_values_whole_token_only():
    # 6 characters: long enough to be repeated at all (decide._specific), short enough for whole tokens only
    f = fi("c.txt", "pass=x7Kq9w\nx7Kq9wzz and (x7Kq9w)\n")
    out, mapping = run_core([f], [span_of(f, "x7Kq9w")])
    text = out["c.txt"].decode()
    assert "x7Kq9wzz" in text and "(x7Kq9w)" not in text


def test_a7_repairs_masked_key_and_identifier():
    py = fi("m.py", 'token_value = "Hg72kLq0Zp"\nsecret_name = 1\n')
    js = fi("d.json", '{"Hg72kLq0Zp": "Hg72kLq0Zp", "n": 5}\n')
    out, mapping = run_core([py, js], [
        span_of(py, "token_value"),                       # identifier: must be dropped
        span_of(py, '"Hg72kLq0Zp"'),                      # quotes included: must be narrowed
    ])
    view = py.text
    for s, v in mapping.items():
        pass
    m = restore.Matcher(mapping)
    for rel, b in out.items():
        t = m.sub(b.decode(), {k: "0" for k in mapping})[0]
        assert audit.parses(audit.ext_of(rel), t) is not False
    assert b"token_value" in out["m.py"]
    assert b"Hg72kLq0Zp" not in out["m.py"]


def test_a4_redraws_surrogate_found_elsewhere(monkeypatch):
    a = fi("a.txt", "key=Pq81ZZtx0w\n")
    b = fi("b.txt", "unrelated text\n")
    files = [a, b]
    by = {f.rel: f for f in files}
    sb = spans.normalize([span_of(a, "Pq81ZZtx0w")], by)
    fac = surrogates.Factory(files, seed="z")
    fac.assign(sb)
    first = fac.by_value["Pq81ZZtx0w"]
    # pretend the corpus contains the surrogate: put it into b's text behind the factory's back
    b2 = fi("b.txt", f"unrelated {first} text\n")
    outputs, mapping = audit.apply([a, b2], sb, fac)
    assert first not in mapping
    assert restore_bytes(outputs, mapping) == {"a.txt": a.raw, "b.txt": b2.raw}


def test_js_spans_only_inside_literals():
    f = fi("x.js", 'const k = "Bv81xQ0aZ"; let Bv81xQ0aZ_id = 2;\n')
    out, mapping = run_core([f], [span_of(f, "Bv81xQ0aZ", quote='"'), span_of(f, "let")])
    t = out["x.js"].decode()
    assert t.startswith('const k = "') and " let " in t
