"""Regressions for the second review (changes after the surrogate, voting and rule rounds). All values invented."""
from __future__ import annotations

import ast
import time

import pytest

from airgap import audit, io as aio, mellum, restore, surrogates
from airgap.model import MaskSpan
from test_core_locality import _mask
from test_mellum import judge, make_client, ok, repo
from test_mellum import env, server  # noqa: F401  (fixtures)


@pytest.mark.parametrize("rel", ["test/api.test.js", "src/Api.java", "lib/api.ts"])
def test_credential_in_a_json_body_inside_a_string_literal(rel):
    text = ("const b2 = '{\"password\": \"Hb6mVr2qXz8k\"}';\n"
            'fetch(u, { body: "{\\"token\\":\\"Rk2mVz9pWt4xQz8vKt3m\\"}" });\n')
    out = _mask(rel, text).split("\n")
    assert "Hb6mVr2qXz8k" not in out[0] and out[0].startswith("const b2 = '{\"password\": \"")
    assert "Rk2mVz9pWt4xQz8vKt3m" not in out[1] and '\\"token\\":\\"' in out[1]     # the key stays


def test_plain_number_lists_are_not_hidden_words():
    text = "scores = [55, 67, 89, 72, 101, 98, 77]\nids = [101, 115, 88, 52, 66, 79]\n"
    from airgap import pipeline, profile, rules
    fi = aio.make_fileinfo("src/stats.py", text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {fi.rel: fi}, profile.build([fi]))
    assert not any(c.tier == "S" for c in cands)
    assert not any(r == "decoded_noise" for c in cands for r, _ in c.evidence)


def test_char_codes_turned_into_text_are_still_a_hidden_word():
    text = "pw = bytes([113, 119, 107, 122, 112, 120, 118, 109, 108]).decode()\n"
    assert "113, 119, 107" not in _mask("src/login.py", text)


def test_internal_endpoint_with_a_version_path_is_masked_and_an_api_group_is_kept():
    text = "API_BASE=api.int.widgetcorp.com/v1\nBILLING=billing.prod.widgetcorp.internal/v2\n"
    out = _mask("deploy/.env", text)
    assert "api.int.widgetcorp.com" not in out and "billing.prod.widgetcorp.internal" not in out
    k8s = "apiVersion: monitoring.widgetcorp.io/v1\nkind: Probe\n"
    assert _mask("deploy/probe.yaml", k8s) == k8s


def test_short_bearer_token_is_masked_without_the_scheme_word():
    text = 'H = {"Authorization": "Bearer Kq7wPzX2mRt9vLs4"}\n'
    out = _mask("client.py", text)
    assert "Kq7wPzX2mRt9vLs4" not in out and '"Authorization": "Bearer ' in out
    ast.parse(out)


def test_libcurl_password_with_an_escaped_quote_is_masked_whole():
    text = 'c.setopt(pycurl.PASSWORD, "Kq7\\"zPk2vXm9t")\n'
    out = _mask("fetch.py", text)
    assert "zPk2vXm9t" not in out and "Kq7" not in out
    ast.parse(out)


def test_tag_stand_ins_do_not_repeat_a_short_masked_value():
    text = "pin=0002\nu1_pw=ab3d\nu2_pw=qw8e\nu3_pw=pl5n\nu4_pw=xc1v\n"
    fi = aio.make_fileinfo("users.env", text.encode())
    vals = ["0002", "ab3d", "qw8e", "pl5n", "xc1v"]
    for seed in ("q", "r", "s", "t"):
        spans = [MaskSpan(fi.rel, text.index(v), text.index(v) + len(v), v, kind="credential") for v in vals]
        outputs, mapping = audit.apply([fi], {fi.rel: spans}, surrogates.Factory([fi], seed=seed))
        out = aio.decode(outputs[fi.rel])
        assert not any(v in out for v in vals), out
        assert aio.encode(restore.Matcher(mapping).sub(out, mapping)[0]) == fi.raw


def test_refused_request_gives_its_tokens_back(env, server):  # noqa: F811
    m = server([{"status": 429, "headers": {"Retry-After": "1"}, "body": {}}, ok("1: SAFE")])
    env(m, GATEWAY_TPM=20000)
    c = make_client()
    t = time.monotonic()
    assert c.complete("p" * 300, 8000) == "1: SAFE"
    # the second attempt needed only the Retry-After second, not a refill of the tokens of the first
    # (5 300 estimated tokens at 12 000 per minute would have been a wait of about 25 s)
    assert time.monotonic() - t < 5.0


def test_first_verdicts_are_all_asked_before_any_further_vote(env, server):  # noqa: F811
    order = []

    def script(prompt):
        order.append(prompt.count("\n["))
        return ok("\n".join(f"{i}: SAFE" for i in range(1, prompt.count("\n[") + 1)))
    m = server([script])
    env(m, GATEWAY_VOTES=3, GATEWAY_MAX_PARALLEL=1)
    _, r = judge(make_client(budget=200.0, finalize=230.0), repo(), list(range(2, 26)))   # 24 items: 3 first batches
    assert len(r.verdicts) == 24
    firsts = [x["max_tokens"] for x in m.calls[:3]]
    assert all(mt == mellum._max_tokens(8, True, mellum.CTX_RADIUS) for mt in firsts)   # the widest view first
    assert len(m.calls) > 3 and all(x["max_tokens"] < firsts[0] for x in m.calls[3:])
