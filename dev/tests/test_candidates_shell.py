"""Hosts and e-mails in unquoted shell command arguments; bracketed IPv6 in URLs."""
from airgap import candidates, lexers
from airgap.candidates import net
from test_lexers_helpers import mk


def run(rel, text):
    fi = mk(rel, text)
    cs = candidates.generate(fi, lexers.lex(fi))
    return {(fi.text[c.start:c.end], c.kind) for c in cs}


SH = """#!/bin/bash
set -e
rsync -az ./out deploy@backup7.corp-test.org:/srv/app
scp build.tgz ops@10.31.4.8:/tmp/
ssh admin@dbhost3:/var/lib
curl -fsS http://[fd12:3456:789a::10]:8080/health
curl https://api.vendor-test.com/v2/ping
mail -s report anna.keller@acme-test.org < out.txt
ping 172.20.9.3
"""


def test_shell_command_arguments_are_candidates():
    got = run("sync.sh", SH)
    for want in (("backup7.corp-test.org", "host"), ("deploy@backup7.corp-test.org", "email"),
                 ("10.31.4.8", "ip"), ("dbhost3", "host"), ("fd12:3456:789a::10", "ip"),
                 ("api.vendor-test.com", "host"), ("anna.keller@acme-test.org", "email"),
                 ("172.20.9.3", "ip")):
        assert want in got, want


def test_shell_candidates_have_cli_role_and_exact_offsets():
    fi = mk("x.sh", SH)
    cs = candidates.generate(fi, lexers.lex(fi))
    for c in cs:
        assert fi.text[c.start:c.end] == c.value and "\n" not in c.value
    ip = next(c for c in cs if c.value == "10.31.4.8")
    assert ip.syntax_role == "cli_arg" and ip.line == 4


def test_shell_quoted_and_comment_still_work_and_no_dupes():
    src = "# notify old.admin@acme-test.org\nHOST='10.5.5.5'\nssh -i key u@web1.acme-test.org 'uptime'\n"
    fi = mk("y.sh", src)
    cs = candidates.generate(fi, lexers.lex(fi))
    spans = [(c.start, c.end, c.kind) for c in cs]
    assert len(spans) == len(set(spans))
    vals = {(c.value, c.kind) for c in cs}
    assert ("old.admin@acme-test.org", "email") in vals and ("10.5.5.5", "ip") in vals
    assert ("web1.acme-test.org", "host") in vals


def test_bracketed_ipv6_in_urls():
    cases = {
        "http://[fd12:3456:789a::10]:8080/": "fd12:3456:789a::10",
        "https://[2001:db8:0:1::5]/x?y=1": "2001:db8:0:1::5",
        "redis://:pw@[fd00::5]:6379/0": "fd00::5",
        "grpc://[FD12:3456:789A:1::10]": "FD12:3456:789A:1::10",
        "http://[fe80::a%25eth0]/": "fe80::a",
        "http://[::ffff:10.0.0.1]:80/": "::ffff:10.0.0.1",
    }
    for text, want in cases.items():
        got = [(text[s:e], k) for s, e, k in net.scan_plain(text)]
        assert (want, "ip") in got, (text, got)
    assert not any("[" in text[s:e] or "]" in text[s:e]
                   for text in cases for s, e, _ in net.scan_plain(text))
    assert [(s, e) for s, e, _ in net.scan_plain("x http://[not:an:ip]/")] == []
