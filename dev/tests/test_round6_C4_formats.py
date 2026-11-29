"""Round 6 / C4 (recall by file format): query pairs that are percent-encoded once more (``k%3Dv%26k2%3Dv2``,
an OAuth 1.0 signature base string, a query nested in a redirect parameter) give each value its own candidate
under its own name, exactly like the plain ``k=v&k2=v2`` form. All values are invented."""
from __future__ import annotations

from airgap import io as aio, pipeline, profile, rules


def _classified(rel: str, text: str):
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {rel: fi}, profile.build([fi]))
    return fi, cands


_BASE = ("GET&https%3A%2F%2Fpics.invalid%2Falbum&file%3Dbeach.png%26oauth_consumer_key%3Dq7w2e9r4t1y6u3i8"
         "%26oauth_nonce%3Dz5x8c1v4b7n2m9k3%26oauth_signature_method%3DHMAC-SHA1%26oauth_timestamp%3D1288877331"
         "%26oauth_token%3Dp0o9i8u7y6t5r4e3%26oauth_version%3D1.0%26size%3Dsmall")


def test_signature_base_string_values_get_their_names():
    text = 'class SigTest {\n  String base = "' + _BASE + '";\n}\n'
    fi, cands = _classified("src/test/SigTest.java", text)
    by = {c.value: c for c in cands if "G1" in c.generators}
    for v, name in (("q7w2e9r4t1y6u3i8", "oauth_consumer_key"), ("z5x8c1v4b7n2m9k3", "oauth_nonce"),
                    ("p0o9i8u7y6t5r4e3", "oauth_token")):
        assert v in by, sorted(by)
        assert by[v].identifier == name
        assert fi.text[by[v].start:by[v].end] == v
        assert by[v].verdict == "SECRET"
    # the non-secret fields of the same string are named too and stay
    assert by["1288877331"].identifier == "oauth_timestamp" and by["1288877331"].verdict != "SECRET"
    assert by["HMAC-SHA1"].verdict != "SECRET"


def test_same_verdict_as_plain_query():
    plain = _BASE.replace("%3D", "=").replace("%26", "&")
    _fi, enc = _classified("src/test/A.java", 'class A {\n  String s = "' + _BASE + '";\n}\n')
    _fi2, pl = _classified("src/test/B.java", 'class B {\n  String s = "' + plain + '";\n}\n')
    secret = lambda cs: sorted(c.value for c in cs if c.verdict == "SECRET" and "G1" in c.generators)  # noqa: E731
    assert secret(enc) == secret(pl) != []


def test_value_followed_by_other_escape_is_not_cut():
    # session%3Dabc%2Fdef: the value goes on past %2F, so no partial span is emitted for it
    text = 'u = "https://app.invalid/cb?next=%2Fhome%3Fsession%3Dkk29dd81mm47%2Fzz"\n'
    _fi, cands = _classified("app/redirect.py", text)
    assert not any(c.value == "kk29dd81mm47" for c in cands)


def test_nested_redirect_query_value_named():
    text = 'u = "https://app.invalid/login?redirect=https%3A%2F%2Fshop.invalid%2Fcb%3Faccess_token%3Dmh38Xq0vLr72Pd51Ka%26lang%3Den"\n'
    _fi, cands = _classified("app/redirect.py", text)
    hit = [c for c in cands if c.value == "mh38Xq0vLr72Pd51Ka"]
    assert hit and hit[0].identifier == "access_token"
    assert hit[0].verdict == "SECRET"
