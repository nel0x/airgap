"""Regressions for the robustness review: time bounds, unclear model answers, redirects, two leak classes.
All values are invented."""
from __future__ import annotations

import base64
import random
import string
import time

from airgap import audit, cli, features as F, io as aio, mellum, restore, surrogates
from airgap.model import MaskSpan
from test_core_locality import _mask

RND = random.Random(5)


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(RND.choice(alphabet) for _ in range(n))


# ------------------------------------------------------------------------------------------------- time bounds

def test_header_value_pattern_does_not_backtrack():
    t = time.monotonic()
    assert F.classify_decoded("image/png" + ",image/webp" * 40 + " default") != "header"
    assert F.classify_decoded("no-cache, no-store, must-revalidate") == "header"
    assert time.monotonic() - t < 1.0


def test_fallback_assignment_pattern_is_linear_on_long_runs():
    t = time.monotonic()
    assert list(cli._FB_ASSIGN.finditer("a." * 40000)) == []
    assert list(cli._FB_ASSIGN.finditer("x-" * 40000 + "a" * 100000)) == []
    assert time.monotonic() - t < 1.0
    assert cli._FB_ASSIGN.search('db.password = "hunter2zz"').group("dq") == "hunter2zz"
    assert cli._FB_ASSIGN.search("my-api_key: abcdef123").group("bare") == "abcdef123"


def test_neighbour_check_has_a_work_budget(monkeypatch):
    monkeypatch.setattr(surrogates, "NEIGHBOUR_WORK", 20000)
    rows = [f"{i},user{i}@corp-mail.de,{_rand(14)}" for i in range(600)]
    fi = aio.make_fileinfo("users.csv", ("\n".join(rows) + "\n").encode())
    spans = []
    for row in rows:
        base = fi.text.index(row)
        _i, mail, pw = row.split(",")
        a = base + row.index(mail)
        b = base + row.index(pw)
        spans += [MaskSpan(fi.rel, a, a + len(mail), mail, kind="email"),
                  MaskSpan(fi.rel, b, b + len(pw), pw, kind="credential")]
    factory = surrogates.Factory([fi], seed="n1")
    outputs, mapping = audit.apply([fi], {fi.rel: spans}, factory)
    assert factory._nb_work <= 0 and len(mapping) == 1200
    out = aio.decode(outputs[fi.rel])
    assert not any(row.split(",")[1] in out or row.split(",")[2] in out for row in rows)
    assert aio.encode(restore.Matcher(mapping).sub(out, mapping)[0]) == fi.raw


def test_one_pass_occurrence_search_agrees_with_the_search_per_form(monkeypatch):
    forms = {_rand(12): None for _ in range(40)}
    keys = list(forms)
    text = " ".join(RND.choice(keys) for _ in range(400)) + " " + keys[0][:8]
    per_form = {f: list(hits) for f, _t, hits in audit._occurrences(text, forms)}
    monkeypatch.setattr(audit, "A6_ONE_PASS_ABOVE", 10)
    one_pass = {f: list(hits) for f, _t, hits in audit._occurrences(text, forms)}
    assert one_pass == {f: h for f, h in per_form.items() if h}


def test_locality_scan_stops_at_its_time_budget():
    line = "token=" + "a" * 900 + " pw=%s " + "a" * 900 + " key=%s\n"
    pws = [(_rand(20), _rand(30)) for _ in range(60)]
    text = "".join(line % p for p in pws)
    fi = aio.make_fileinfo("r.txt", text.encode())
    spans = []
    for pw, key in pws:
        a, b = text.index(pw), text.index(key)
        spans += [MaskSpan(fi.rel, a, a + len(pw), pw, kind="credential", surrogate=_rand(20)),
                  MaskSpan(fi.rel, b, b + len(key), key, kind="token", surrogate=_rand(30))]
    seen: set = set()
    t = time.monotonic()
    audit._bleeds({fi.rel: fi}, {fi.rel: spans}, budget_s=0.2, seen=seen)
    assert time.monotonic() - t < 5.0 and 0 < len(seen) < 60
    # a later scan covers exactly the lines of the first one
    again: set = set()
    audit._bleeds({fi.rel: fi}, {fi.rel: spans}, only=seen, seen=again)
    assert again == seen


# ------------------------------------------------------------------------------------------------- Mellum2

def test_both_verdict_words_on_one_line_are_no_clear_verdict():
    p = mellum.parse_answer
    assert p("1: SAFE or SECRET", 2)[0] == {1: "SECRET"}
    assert p("1: SAFE/SECRET", 2)[0] == {1: "SECRET"}
    assert p("1: SAFE (SECRET if real)", 2)[0] == {1: "SECRET"}
    assert p("1: SAFE - not a secret, a placeholder\n2: SECRET", 2)[0] == {1: "SAFE", 2: "SECRET"}


def test_redirects_are_not_followed():
    assert mellum._NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://elsewhere.invalid/") is None
    assert any(isinstance(h, mellum._NoRedirect) for h in mellum._OPENER.handlers)


# ------------------------------------------------------------------------------------------------- rules

def _pem(kind: str) -> str:
    body = "\n".join(_rand(64, string.ascii_letters + string.digits + "+/") for _ in range(10))
    return base64.b64encode(f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n".encode()).decode()


def test_private_key_stored_as_base64_is_masked_and_the_certificate_is_kept():
    key, cert = _pem("RSA PRIVATE KEY"), _pem("CERTIFICATE")
    assert F.classify_decoded(base64.b64decode(key).decode()) == "private_key"
    text = ("apiVersion: v1\nkind: Config\nusers:\n- name: dev\n  user:\n"
            f"    client-certificate-data: {cert}\n    client-key-data: {key}\n")
    out = _mask("kubeconfig.yaml", text)
    assert key not in out and cert in out


def test_random_fallback_of_a_placeholder_expression_is_masked_and_a_plain_default_is_kept():
    pw = "Kq7vLm2xPz9wR4tY"
    text = ("services:\n  db:\n    environment:\n"
            f"      POSTGRES_PASSWORD: ${{POSTGRES_PASSWORD:-{pw}}}\n"
            "      POSTGRES_USER: ${POSTGRES_USER:-postgres}\n")
    out = _mask("docker-compose.yml", text)
    assert pw not in out and "${POSTGRES_USER:-postgres}" in out and out.count("\n") == text.count("\n")
