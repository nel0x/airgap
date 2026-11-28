"""Tests for candidates/encoded.py (G7 decoder chain, G8 split reconstruction). All values are invented."""
from __future__ import annotations

import base64

from airgap import candidates as C
from airgap.candidates import encoded
from airgap.model import Token

from test_candidates_cred import gen, has, lit_tokens, mk, span_of


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


# ================================================================================ G7 decoders

def test_g7_base64_password_and_token():
    pw = "Wolkenturm88?"
    tok = "sk_live_" + "4fG7hJ2kL9mN3pQ5rS8tV1wX"
    text = f'legacy_token = "{b64(pw)}"\nSTRIPE_KEY: {b64(tok)}\n'
    _, cands = gen(text)
    c = has(cands, text, b64(pw), "G7")
    assert c.encoding == "b64" and c.decoded == pw
    c2 = has(cands, text, b64(tok), "G7")
    assert c2.decoded == tok and c2.kind == "token"


def test_g7_basic_auth_blob_only_with_user_pass_decoded():
    blob = b64("svc_export:tin-hull84")
    text = f"GET /api/v3/invoices HTTP/1.1\nAuthorization: Basic {blob}\n"
    _, cands = gen(text, [], rel="req.http", fmt="http")
    c = has(cands, text, blob, "G7")
    assert c.decoded == "svc_export:tin-hull84"
    assert c.kind == "credential"
    assert "G3" in c.generators
    assert all("Basic" not in x.value for x in cands)


def test_g7_base64url_and_padding_free():
    v = b64url("tq~?Lm>8x#Z2kP0w")
    assert "-" in v or "_" in v
    text = f'cfg = "{v}"\n'
    _, cands = gen(text)
    c = has(cands, text, v, "G7")
    assert c.encoding == "b64url" and c.decoded == "tq~?Lm>8x#Z2kP0w"


def test_g7_hex_and_double_hex_stack():
    inner = "d322284520b827d1f00a874ab88e8ddf"
    once = inner.encode().hex()
    text = f'var signingKeyHex = "{once}"\n'
    _, cands = gen(text, rel="k.go", lang="go")
    c = has(cands, text, once, "G7")
    assert c.encoding == "hex" and c.decoded == inner


def test_g7_stacked_base64_of_base64_token():
    inner = "ghp_" + "Zq8vNz2LkT0wXr7mQ2pLs9Ab3Cd4Ef5Gh6Ij"
    outer = b64(b64(inner))
    text = f"notes: {outer}\n"
    _, cands = gen(text, rel="n.yml", fmt="yaml")
    c = has(cands, text, outer, "G7")
    assert c.decoded == b64(inner)
    assert c.kind == "token"


def test_g7_charcodes_number_list_only():
    secret = "xnGFBjAgOnOvbgpA"
    codes = ", ".join(str(ord(ch)) for ch in secret)
    text = (f"const partnerKey = String.fromCharCode({codes});\n"
            f"master_password = string([]byte{{{codes}}})\n"
            f"session = create(password: [{codes}].pack('c*'))\n")
    _, cands = gen(text, rel="a.js", lang="js")
    for nth in range(3):
        c = has(cands, text, codes, "G7", nth=nth)
        assert c.encoding == "charcodes" and c.decoded == secret
    assert all("fromCharCode" not in x.value for x in cands if "G7" in x.generators)


def test_g7_hex_charcodes_escapes_and_urlencoding():
    hexcodes = ", ".join(hex(ord(ch)) for ch in "Pq7Lm2Zx")
    esc = "".join(f"\\x{ord(ch):02x}" for ch in "Rk4vQ9zL")
    uni = "".join(f"\\u{ord(ch):04x}" for ch in "Tz8Wq3Np")
    url = "p%40ss%21w0rd%23x"
    text = (f"key = bytes([{hexcodes}])\n"
            f's = "{esc}"\n'
            f't = "{uni}"\n'
            f"u = 'https://h.example.org/?k={url}'\n")
    _, cands = gen(text)
    assert has(cands, text, hexcodes, "G7").decoded == "Pq7Lm2Zx"
    c = has(cands, text, esc, "G7")
    assert c.encoding == "escapes" and c.decoded == "Rk4vQ9zL"
    assert has(cands, text, uni, "G7").decoded == "Tz8Wq3Np"
    cu = has(cands, text, url, "G7")
    assert cu.encoding == "urlenc" and cu.decoded == "p@ss!w0rd#x"


def test_g7_hex_byte_list_with_letters_and_trailing_comma():
    lst = "8e, 8c, e4, 2, 5, bd, ac, 15, cc, 19, f6, d3, 47, 3f,"
    text = f"\tauthData := []byte{{{lst}\n\t\t11, 22}}\n"
    _, cands = gen(text, rel="v.go", lang="go")
    has(cands, text, lst, "G7")


def test_g7_binary_and_harmless_shapes_do_not_crash_or_fake_decodes():
    sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    text = f'release_sha256 = "{sha}"\nversion = "1.2.3"\nids = [1, 2, 3, 4, 5, 6, 7]\n'
    _, cands = gen(text)
    c = has(cands, text, sha, "G1")       # 3.6: proposed (rules judge the hash context) ...
    assert c.encoding == ""                # ... but no decoding of random bytes
    assert not any(x.encoding == "charcodes" for x in cands)


def test_decode_helpers():
    assert encoded.decode_once(b64("hello-world")) == ("hello-world", "b64")
    assert encoded.decode_once("68656c6c6f2d776f726c64") == ("hello-world", "hex")
    assert encoded.decode_once("abc") is None
    assert encoded.decode_once("ZZZZZZZZZZZ") is None
    assert encoded.decode_charcodes("104, 105, 106, 107") == "hijk"
    assert encoded.decode_charcodes("1, 2, 3, 4") is None


# ================================================================================ G8 split reconstruction

def test_g8_plus_concatenation_each_part_its_span_same_group():
    text = "admin_password = \"qavtrhzblmwsde\" + \"pgoxuni\"\n"
    _, cands = gen(text, rel="main.tf", lang="hcl")
    a = has(cands, text, "qavtrhzblmwsde", "G8")
    b = has(cands, text, "pgoxuni", "G8")
    assert a.group == b.group != ""
    assert a.decoded == "qavtrhzblmwsdepgoxuni"
    assert a.kind == "credential"


def test_g8_variables_assigned_in_same_file():
    text = ('DB_USER = "svc_metrics"\n'
            "# assembled at import time\n"
            '_STORE_PW_A = "Jonat"\n'
            '_STORE_PW_B = "swald-29!"\n'
            "DB_PW = _STORE_PW_A + _STORE_PW_B\n")
    _, cands = gen(text)
    a = has(cands, text, "Jonat", "G8")
    b = has(cands, text, "swald-29!", "G8")
    assert a.group == b.group != ""
    assert a.decoded == "Jonatswald-29!"
    assert a.kind == "credential"


def test_g8_split_base64_token_border_case():
    """3.6: token split in two and base64-encoded."""
    token = "sk-live-" + "8fJ2aQ7mZx4LpR9t"
    enc = b64(token)
    p1, p2 = enc[:11], enc[11:]
    text = f'const k = "{p1}" + "{p2}";\n'
    _, cands = gen(text, rel="a.js", lang="js")
    a = has(cands, text, p1, "G8")
    b = has(cands, text, p2, "G8")
    assert a.group == b.group
    assert a.encoding == "b64" and a.decoded == token
    assert a.kind in ("token", "credential")


def test_g8_other_operators_join_format_template_and_adjacency():
    text = ('$pw = \'Lm4Qz\' . \'9xT2v\';\n'
            'local t = "Rt5Wy" .. "8uP1n"\n'
            'secret = "".join(["Hq7", "Lm2Zx9"])\n'
            'key := fmt.Sprintf("%s%s", "Vb6Nm", "3Kq8z")\n'
            'tok = ("Zq8vN" "z2LkT0")\n')
    _, cands = gen(text, lit_tokens(text))
    pairs = [("Lm4Qz", "9xT2v"), ("Rt5Wy", "8uP1n"), ("Hq7", "Lm2Zx9"), ("Vb6Nm", "3Kq8z"),
             ("Zq8vN", "z2LkT0")]
    for x, y in pairs:
        a = has(cands, text, x, "G8")
        b = has(cands, text, y, "G8")
        assert a.group == b.group != "", (x, y)
        assert a.decoded == x + y


def test_g8_template_literal_of_variables():
    text = ('const A = "Wn4Rt";\nconst B = "8YpQ2z";\nconst url = `${A}${B}`;\n')
    _, cands = gen(text, rel="t.js", lang="js")
    a = has(cands, text, "Wn4Rt", "G8")
    b = has(cands, text, "8YpQ2z", "G8")
    assert a.group == b.group and a.decoded == "Wn4Rt8YpQ2z"


def test_g8_plain_message_concatenation_is_not_split_without_two_literals():
    text = 'msg = "Hello, " + name\n'
    _, cands = gen(text)
    assert not any("G8" in c.generators for c in cands)


# ================================================================================ restricted + robustness

def test_encoded_does_not_run_on_restricted_files():
    text = f'k = "{b64("svc:Pa55w0rd-x")}"\n'
    fi = mk(text, restricted=True)
    cands = C.generate(fi, lit_tokens(text))
    assert not any(g in ("G7", "G8") for c in cands for g in c.generators)


def test_random_text_never_breaks_the_contract():
    import random
    rng = random.Random(7)
    alphabet = "abcXYZ019 =:;,\"'`+./\\-_@{}()[]#\n\r\t%$"
    for _ in range(200):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 300)))
        fi = mk(text)
        cands = C.generate(fi, C.fallback_tokens(fi))
        for c in cands:
            assert 0 <= c.start < c.end <= len(text)
            assert c.value == text[c.start:c.end]
            assert "\n" not in c.value and "\r" not in c.value


def test_generate_is_picklable():
    import pickle
    text = f'a = "{b64("svc:Pa55w0rd-x")}" + "Zq8vNz2LkT0w"\n'
    _, cands = gen(text)
    assert pickle.loads(pickle.dumps(cands))[0].value == cands[0].value
