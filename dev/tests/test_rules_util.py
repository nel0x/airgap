"""Hand-built FileInfo / Candidate helpers for the classification tests. All values are invented."""
from __future__ import annotations

import base64

from airgap import decide, rules
from airgap.model import Candidate, FileInfo, RepoProfile


def make_file(rel: str, text: str, fmt: str = "code", role: str = "source", testvector: bool = False) -> FileInfo:
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    if starts and starts[-1] == len(text) and len(starts) > 1:
        starts.pop()
    raw = text.encode("utf-8", "surrogateescape")
    return FileInfo(rel=rel, raw=raw, text=text, line_starts=starts, fmt=fmt, role=role, testvector=testvector)


def cand(fi: FileInfo, value: str, kind: str = "generic", gens=("G1",), role: str = "string_literal",
         ident: str = "", nth: int = 0, **kw) -> Candidate:
    """Candidate for the nth occurrence of value in fi, with line/col/line_text/quote filled like G1 does."""
    pos = -1
    for _ in range(nth + 1):
        pos = fi.text.index(value, pos + 1)
    line = fi.line_of(pos)
    ls, le = fi.line_span(line)
    q = ""
    if pos > 0 and fi.text[pos - 1] in "\"'`" and fi.text[pos + len(value):pos + len(value) + 1] == fi.text[pos - 1]:
        q = fi.text[pos - 1]
    c = Candidate(file=fi.rel, start=pos, end=pos + len(value), value=value, kind=kind, generators=set(gens),
                  syntax_role=role, identifier=ident.lower(), line=line, col=pos - ls + 1,
                  line_text=fi.text[ls:le], quote=q)
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def classify(cands: list[Candidate], files: list[FileInfo], profile: RepoProfile | None = None):
    for i, c in enumerate(cands):
        c.id = i
    rules.classify(cands, {f.rel: f for f in files}, profile or RepoProfile())
    return cands


def masked_values(cands, files, profile=None, verdicts=None, extras=None) -> set[str]:
    """Run rules + cluster + finalize without Mellum; return the masked span texts."""
    from airgap import cluster
    by = {f.rel: f for f in files}
    prof = profile or RepoProfile()
    classify(cands, files, prof)
    hard = [c for c in cands if c.tier == "H"]
    clusters = cluster.build(hard, by)
    v = {}
    if verdicts:
        for cl in clusters:
            vals = {cands[m].value for m in cl.members}
            for val, verdict in verdicts.items():
                if val in vals:
                    v[cl.key] = verdict
    spans = decide.finalize(cands, clusters, v, extras or [], by, prof)
    return {s.value for s in spans}


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def iban(country: str, bban: str) -> str:
    """Valid IBAN (mod 97) for an invented BBAN."""
    rearranged = bban + country + "00"
    num = int("".join(str(int(ch, 36)) for ch in rearranged))
    check = 98 - num % 97
    return f"{country}{check:02d}{bban}"


def jwt(header: dict, payload: dict, sig: str = "c2lnbmF0dXJlLXBsYWNlaG9sZGVyLXZhbHVl") -> str:
    import json
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(payload)}.{sig}"


def test_helpers_build_consistent_candidates():
    fi = make_file("a.py", 'x = 1\npassword = "q8vNz2LkT0wR"\n')
    c = cand(fi, "q8vNz2LkT0wR", ident="password")
    assert c.line == 2 and fi.text[c.start:c.end] == c.value and c.quote == '"'
    assert iban("DE", "123456780000000001")[:2] == "DE"
