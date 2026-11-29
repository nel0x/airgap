"""Prompt variants for dev/eval/mellum_bench.py. Every example value in here is invented.

A variant is a dict: build(mellum, items, files, profile) -> prompt text; optional batch (items per request),
think (default True), max_tokens(n, think), parse(text, n) -> {number: verdict}, salt (cache separation).
"""
from __future__ import annotations


def _base(mellum, items, files, profile):
    return mellum._build_prompt(items, files, profile).text


def _with_context(radius: int):
    def build(mellum, items, files, profile):
        out = [mellum._HEAD + mellum._profile_block(profile)]
        last = None
        for n, it in enumerate(items, 1):
            first = it.reps[0]
            if it.file != last:
                out.append(f"FILE {it.file}")
                last = it.file
            fi = files.get(first.file)
            if fi is not None and radius:
                lo, hi = max(1, first.line - radius), min(len(fi.line_starts), first.line + radius)
                for ln in range(lo, hi + 1):
                    if ln == first.line:
                        out.append(f"[{n}] {mellum._mark(first)}")
                    else:
                        t = fi.line_text(ln).rstrip()
                        if t.strip():
                            out.append(f"      {t.strip()[:160]}")
            else:
                out.append(f"[{n}] {mellum._mark(first)}")
            if first.decoded and first.decoded != first.value:
                out[-1] += f"   (decodes to: {mellum._short(first.decoded, 80)})"
        out.append(mellum._TAIL)
        return "\n".join(out)
    return build


_GUIDE_HEAD = """Classify each numbered value from a source repository as SECRET or SAFE. The value stands between « » on its line.

SECRET
- a password, passphrase, key or token that is used or could be used: also in tests, fixtures, examples and docs, also when it is short, weak or reads like nonsense letters (password: "qhrwe" is SECRET)
- a random-looking value (hex, base64, mixed letters and digits) assigned to a field of a configuration or data file, also when the field name sounds harmless or says nothing; it is SAFE only when the name or the line says hash, checksum, digest, fingerprint, id, public key or certificate
- the host of an own service, such as <service>-<role>.<company>.<tld> (orders-standby.<company>.io, jenkins.<company>.de), hosts under .internal, .corp, .lan, concrete private IP addresses of own machines
- personal data of a real person

SAFE
- text that is not a credential although the field is named like one: a label, a message, UI text, the translation of the word "password"
- placeholders, templates and dummies: <token>, ${VAR}, xxxx, changeme, "password", "secret", foo, bar, obviously fake sequences such as AABBCC or 123456
- names of variables, keys, files, users, algorithms, environment variables; paths; versions; dates; plain numbers
- public things: public keys, certificates, hosts of public products and vendors, cluster-local service names (*.svc.cluster.local), documentation and example addresses
- hashes, checksums, UUIDs and other identifiers; random test data in test code that no credential name is attached to
- role mailboxes, fictional or test persons
"""


def _guide(mellum, items, files, profile):
    return mellum._build_prompt(items, files, profile).text.replace(mellum._HEAD, _GUIDE_HEAD, 1)


def _guide_ctx(radius: int):
    inner = _with_context(radius)

    def build(mellum, items, files, profile):
        return inner(mellum, items, files, profile).replace(mellum._HEAD, _GUIDE_HEAD, 1)
    return build


_PW_NOTE = ('A value under a password, secret or token name is SECRET also when it is short or reads like nonsense '
            'letters, unless it is a placeholder, a label or UI text.\n')


def _ctx_note(radius: int, note: str):
    inner = _with_context(radius)

    def build(mellum, items, files, profile):
        return inner(mellum, items, files, profile).replace(mellum._HEAD, mellum._HEAD + note, 1)
    return build


def _big(n, think):
    return 1800 * n + 3000 if think else 12 * n + 100


VARIANTS = {
    "base": {"build": _base},
    "base_b1": {"build": _base, "batch": 1},
    "base_b4": {"build": _base, "batch": 4},
    "base_b16": {"build": _base, "batch": 16},
    "nothink": {"build": _base, "think": False, "batch": 8},
    "ctx1": {"build": _with_context(1)},
    "ctx3": {"build": _with_context(3)},
    "guide": {"build": _guide},
    "guide_b1": {"build": _guide, "batch": 1},
    "guide_ctx2": {"build": _guide_ctx(2)},
    "ctx5": {"build": _with_context(5)},
    "ctx8": {"build": _with_context(8)},
    "ctx3_b4": {"build": _with_context(3), "batch": 4},
    "ctx3_mt": {"build": _with_context(3), "max_tokens": _big},
    "ctx5_mt": {"build": _with_context(5), "max_tokens": _big},
    "ctx3_pw": {"build": _ctx_note(3, _PW_NOTE), "max_tokens": _big},
    # without the thinking phase: about 1 s and 20 output tokens per request
    "nothink_ctx3": {"build": _with_context(3), "think": False},
    "nothink_ctx5": {"build": _with_context(5), "think": False},
    "nothink_b1": {"build": _base, "think": False, "batch": 1},
    "nothink_ctx5_b1": {"build": _with_context(5), "think": False, "batch": 1},
}
