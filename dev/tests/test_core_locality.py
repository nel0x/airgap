"""Audit A10 (diff locality) and the narrowing of ``login@host:path`` remotes. All values are invented."""
from __future__ import annotations

import difflib

from airgap import audit, decide, io as aio, pipeline, profile, restore, rules, surrogates
from airgap.model import MaskSpan

PW, IP = "Otto&1920", "10.77.31.5"
LINE = f"      - DATABASE_URL=postgres://app:{PW}@{IP}:5432/app\n"


def _spans(fi, pw_surr="", ip_surr=""):
    a, b = fi.text.index(PW), fi.text.index(IP)
    return [MaskSpan(fi.rel, a, a + len(PW), PW, kind="credential", surrogate=pw_surr),
            MaskSpan(fi.rel, b, b + len(IP), IP, kind="ip", surrogate=ip_surr)]


def _outside_segments(orig: str, out: str, masked) -> int:
    """The check a line diff applies: changed segments that touch no masked span."""
    n = 0
    for a, b in zip(orig.split("\n"), out.split("\n")):
        base = orig.index(a)
        for op, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if op in ("replace", "delete") and not any(s - base < i2 and i1 < e - base for s, e in masked):
                n += 1
    return n


def test_bleed_is_detected_when_a_surrogate_aligns_with_its_neighbour():
    fi = aio.make_fileinfo("compose.yml", LINE.encode())
    # the IP surrogate shares digits with the end of the password: a diff aligns across the "@"
    spans = _spans(fi, pw_surr="Zalx&0174", ip_surr="192.0.2.101")
    assert audit._bleeds({fi.rel: fi}, {fi.rel: spans}) == [(PW, IP)]


def test_no_bleed_for_unrelated_surrogates():
    fi = aio.make_fileinfo("compose.yml", LINE.encode())
    spans = _spans(fi, pw_surr="Qmvw&6058", ip_surr="192.0.2.55")
    assert audit._bleeds({fi.rel: fi}, {fi.rel: spans}) == []


def test_apply_leaves_no_bleed_and_restores():
    text = LINE * 1 + "".join(f"      - URL_{i}=postgres://app:Pw{i}x&19{i}2@10.20.30.{i + 41}:5432/app\n"
                              for i in range(10, 40))
    fi = aio.make_fileinfo("compose.yml", text.encode())
    spans = _spans(fi)
    for i in range(10, 40):
        pw, ip = f"Pw{i}x&19{i}2", f"10.20.30.{i + 41}"
        a, b = text.index(pw), text.index(ip + ":")
        spans += [MaskSpan(fi.rel, a, a + len(pw), pw, kind="credential"),
                  MaskSpan(fi.rel, b, b + len(ip), ip, kind="ip")]
    spans.sort(key=lambda s: s.start)
    masked = [(s.start, s.end) for s in spans]
    for seed in ("l1", "l2", "l3"):
        outputs, mapping = audit.apply([fi], {fi.rel: [MaskSpan(**vars(s)) for s in spans]},
                                       surrogates.Factory([fi], seed=seed))
        out = aio.decode(outputs[fi.rel])
        assert _outside_segments(text, out, masked) == 0
        assert PW not in out and IP not in out
        m = restore.Matcher(mapping)
        assert aio.encode(m.sub(out, mapping)[0]) == fi.raw


def test_a10_can_be_switched_off(monkeypatch):
    monkeypatch.setenv("GATEWAY_A10", "off")
    fi = aio.make_fileinfo("compose.yml", LINE.encode())
    outputs, mapping = audit.apply([fi], {fi.rel: _spans(fi)}, surrogates.Factory([fi], seed="l1"))
    assert PW not in aio.decode(outputs[fi.rel]) and len(mapping) == 2


# ---------------------------------------------------------------------------------------------------------
# login@host:path
# ---------------------------------------------------------------------------------------------------------

def _mask(rel: str, text: str) -> str:
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    by_rel = {fi.rel: fi}
    prof = profile.build([fi])
    rules.classify(cands, by_rel, prof)
    spans = decide.finalize(cands, [], {}, [], by_rel, prof)
    from airgap import spans as spans_mod
    outputs, _ = audit.apply([fi], spans_mod.normalize(spans, by_rel), surrogates.Factory([fi], seed="r"))
    return aio.decode(outputs[fi.rel])


def test_remote_spec_keeps_the_login_and_masks_the_host():
    text = ("#!/bin/sh\n"
            "rsync -az /var/backups/ backup@falcon.corp-ops.io:/srv/dumps/\n"
            "ssh deploy@falcon.corp-ops.io uptime\n")
    out = _mask("scripts/backup.sh", text).split("\n")
    assert "falcon.corp-ops.io" not in "\n".join(out)
    assert out[1].startswith("rsync -az /var/backups/ backup@") and out[1].endswith(":/srv/dumps/")
    assert out[2].startswith("ssh deploy@") and out[2].endswith(" uptime")
    # one host, one surrogate
    assert out[1].split("backup@")[1].split(":")[0] == out[2].split("deploy@")[1].split(" ")[0]


def test_mail_address_in_a_command_stays_one_value():
    text = "#!/bin/sh\nmail -s hello jana.berger@corp-ops.io < /dev/null\n"
    out = _mask("scripts/notify.sh", text).split("\n")[1]
    assert "jana.berger" not in out and "corp-ops.io" not in out


def test_ssh_remote_shape():
    fi = aio.make_fileinfo("a.sh", b"scp x.tgz ops@gw.corp-ops.io:~/in/\nsee ops@gw.corp-ops.io: thanks\n")
    v = "ops@gw.corp-ops.io"
    a = fi.text.index(v)
    b = fi.text.index(v, a + 1)
    assert decide._ssh_remote(fi, a, a + len(v), v)
    assert not decide._ssh_remote(fi, b, b + len(v), v)          # ": " is prose, not a remote path
