"""Round 6 / C3: credentials inside command lines, libcurl option calls and SQL statements.
All values are invented."""
from __future__ import annotations

from airgap import io as aio
from airgap import pipeline, profile, rules

from test_core_locality import _mask


def _verdicts(rel: str, text: str) -> dict[str, list[str]]:
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {fi.rel: fi}, profile.build([fi]))
    out: dict[str, list[str]] = {}
    for c in cands:
        out.setdefault(c.value, []).append(c.tier)
    return out


# ------------------------------------------------------------------------------------------- libcurl options

def test_libcurl_password_options_mask_the_literal_only():
    text = ('<?php\n$h = curl_init();\n'
            'curl_setopt($h, CURLOPT_PASSWORD, "brisk-otter");\n'
            'curl_setopt($h, CURLOPT_PROXYPASSWORD, \'quill44\');\n'
            'curl_setopt($h, CURLOPT_XOAUTH2_BEARER, "Tq8wLm2vZr5kXn7p");\n')
    out = _mask("lib/fetch.php", text)
    for v in ("brisk-otter", "quill44", "Tq8wLm2vZr5kXn7p"):
        assert v not in out
    assert out.count("CURLOPT_PASSWORD, \"") == 1 and "CURLOPT_PROXYPASSWORD, '" in out
    assert out.count("\n") == text.count("\n")


def test_pycurl_and_c_options():
    py = 'import pycurl\nc = pycurl.Curl()\nc.setopt(pycurl.KEYPASSWD, "mossy-lantern7")\nc.setopt(c.PASSWORD, "fjord19")\n'
    out = _mask("tools/pull.py", py)
    assert "mossy-lantern7" not in out and "fjord19" not in out
    cc = 'curl_easy_setopt(h, CURLOPT_TLSAUTH_PASSWORD, "cobalt-heron");\n'
    assert "cobalt-heron" not in _mask("src/net.c", cc)


def test_libcurl_option_with_a_variable_or_placeholder_is_kept():
    text = ('<?php\ncurl_setopt($h, CURLOPT_PASSWORD, "$pass");\n'
            'curl_setopt($h, CURLOPT_PASSWORD, "<your-password>");\n'
            'curl_setopt($h, CURLOPT_USERNAME, "harbor");\n')
    assert _mask("lib/fetch.php", text) == text


# ------------------------------------------------------------------------------------------- curl command line

def test_curl_proxy_user_short_flag_and_attached_user():
    text = ("curl -U relay:Vk3pQz8mWn2t -x http://proxy.corp-lan.net:3128 https://pkg.corp-lan.net/a\n"
            "curl -s -udeploy:Rm7tXq4zLw9b https://pkg.corp-lan.net/b\n")
    v = _verdicts("ops/fetch.sh", text)
    assert v["Vk3pQz8mWn2t"] == ["S"] or "S" in v["Vk3pQz8mWn2t"]
    out = _mask("ops/fetch.sh", text)
    assert "Vk3pQz8mWn2t" not in out and "Rm7tXq4zLw9b" not in out
    assert "relay:" in out and "-U " in out


def test_curl_client_certificate_password():
    text = "curl --cert certs/client.pem:Hw6rKt2nQz8v https://api.corp-lan.net/x\ncurl -E ./id.p12:Jm4vRq7tLx2c https://api.corp-lan.net/y\n"
    out = _mask("ops/call.sh", text)
    assert "Hw6rKt2nQz8v" not in out and "Jm4vRq7tLx2c" not in out
    assert "certs/client.pem:" in out and "./id.p12:" in out


def test_flags_of_other_commands_are_not_curl_passwords():
    text = ("docker run -u 1000:1000 img\n"
            "curl -s https://api.corp-lan.net/x | grep -E 'build.id:release'\n"
            "curl --cert C:\\certs\\me.pem https://api.corp-lan.net/x\n"
            "curl -U \"$PROXY_USER:$PROXY_PASS\" https://api.corp-lan.net/x\n")
    assert _mask("ops/misc.sh", text) == text


def test_xml_escaped_quotes_stay_outside_the_mask():
    text = ('<jobs>\n  <cmd>curl -u &quot;svc:Pz7wKm3qTr8x&quot; https://ci.corp-lan.net/hook</cmd>\n</jobs>\n')
    v = _verdicts("ci/jobs.xml", text)
    assert v.get("Pz7wKm3qTr8x") == ["S"]          # the curl password itself, without the escaped quote


# ------------------------------------------------------------------------------------------- SQL statements

def test_mysql_identified_with_plugin_by():
    text = ("CREATE USER 'rep'@'%' IDENTIFIED WITH mysql_native_password BY 'tqvz41k';\n"
            "ALTER USER 'rep2'@'%' IDENTIFIED WITH 'auth_vault_plugin' BY \"mwrk72p\";\n")
    out = _mask("db/init.sql", text)
    assert "tqvz41k" not in out and "mwrk72p" not in out
    assert "mysql_native_password" in out and "auth_vault_plugin" in out


def test_set_password_statement():
    text = ("SET PASSWORD FOR 'rep'@'localhost' = PASSWORD('hwqo64z');\n"
            "SET PASSWORD = 'jfxa37q';\n")
    out = _mask("db/reset.sql", text)
    assert "hwqo64z" not in out and "jfxa37q" not in out


def test_unicode_literal_after_with_password():
    text = "ALTER LOGIN svc_report WITH PASSWORD = N'vxkp73r';\n"
    assert "vxkp73r" not in _mask("db/logins.sql", text)


def test_sql_placeholders_are_kept():
    text = ("SET PASSWORD FOR 'rep'@'%' = '<new-reporting-pw>';\n"
            "CREATE USER 'rep'@'%' IDENTIFIED WITH mysql_native_password BY '${REPORTING_DB_PW}';\n")
    assert _mask("db/init.sql", text) == text
