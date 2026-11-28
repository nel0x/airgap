"""Clustering of tier-H candidates (spec 8.7): one Mellum verdict per pattern instead of per value.

Key: file (format for test-vector files), normalised identifier, alphabet class, length bucket, syntax role,
generator set and effective kind. Mixed value forms under one identifier fall apart through alphabet and
length bucket. Priority = weight x uncertainty x cluster size (spec 8.8).
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from . import features as F
from .model import Candidate, Cluster, FileInfo
from .util import alphabet_class

CONTEXT_KINDS = frozenset({"host", "ip", "cidr", "person", "email", "phone", "address", "iban", "url"})
_IDENT_NORM = re.compile(r"[\d_\-\s.\[\]'\"]+")


def cluster_key(c: Candidate, fi: FileInfo | None) -> tuple:
    f = c.features or {}
    loc = ("fmt:" + (fi.fmt or "text")) if fi is not None and getattr(fi, "testvector", False) else c.file
    ident = _IDENT_NORM.sub("", (c.identifier or "").lower())
    alpha = f.get("alpha") or alphabet_class(c.value[:F.MAX_ANALYSE])
    # noise-like values (random, gibberish, impossible letter pairs) never share a cluster with readable ones:
    # three representatives must speak for every member ("configured" next to "sskqnvbe" in one comment file)
    v = c.value[:F.MAX_ANALYSE]
    noise = "n" if (f.get("random") or f.get("gibberish") or f.get("noisy") or (
        v.isalpha() and len(v) >= 6 and F.letter_noise(v))) else "p"
    return (loc, ident, alpha, F.length_bucket(len(c.value)), c.syntax_role,
            ",".join(sorted(c.generators)), f.get("ekind") or c.kind, noise)


def _points(c: Candidate) -> float:
    p = (c.features or {}).get("points")
    if p is None:
        p = sum(x for _, x in c.evidence) if c.evidence else 3
    return float(p)


def _weight(c: Candidate) -> float:
    f = c.features or {}
    disguised = (
        c.syntax_role in ("comment", "prose")
        or bool(c.encoding) or bool(f.get("decoded"))
        or bool(c.group)
        or (f.get("ekind") or c.kind) in CONTEXT_KINDS
        or (f.get("sem") in ("neutral", "none", "id") and f.get("random"))
        or f.get("positional") == "password"
    )
    return 2.0 if disguised else 1.0


def _representatives(members: list[Candidate]) -> list[int]:
    seen, distinct = set(), []
    for c in members:
        if c.value not in seen:
            seen.add(c.value)
            distinct.append(c)
    if len(distinct) <= 3:
        return [c.id for c in distinct]
    idx = (0, len(distinct) // 2, len(distinct) - 1)
    return [distinct[i].id for i in idx]


def build(hard: list[Candidate], files: dict[str, FileInfo]) -> list[Cluster]:
    groups: dict[tuple, list[Candidate]] = defaultdict(list)
    for c in hard:
        groups[cluster_key(c, files.get(c.file))].append(c)
    clusters: list[Cluster] = []
    used: set[str] = set()
    for key, members in groups.items():
        members.sort(key=lambda c: c.id)
        mean = sum(_points(c) for c in members) / len(members)
        uncertainty = max(0.1, 1.0 - abs(mean - 3.0) / 3.0)
        weight = max(_weight(c) for c in members)
        k = "c" + hashlib.sha1(repr(key).encode("utf-8", "surrogateescape")).hexdigest()[:12]
        n = 1
        while k in used:
            n += 1
            k = k[:13] + f"-{n}"
        used.add(k)
        clusters.append(Cluster(key=k, members=[c.id for c in members],
                                representatives=_representatives(members),
                                priority=round(weight * uncertainty * len(members), 6)))
    clusters.sort(key=lambda cl: (-cl.priority, cl.key))
    return clusters
