"""Glue for phases 0-2: files -> candidates -> verdicts -> MaskSpans. Every stage degrades instead of raising."""
from __future__ import annotations

from .model import FileInfo, MaskSpan, RepoProfile
from .util import Deadline, log


def _safe(what: str, fn, *args, default=None):
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001  never let a value reach a traceback
        log(f"{what} failed: {type(exc).__name__}", "warn")
        return default


def gather(files: list[FileInfo]) -> list:
    """Phase 1 for all text files. Candidate ids are assigned here, in stable file order."""
    from . import candidates, filetypes, lexers
    cands = []
    for fi in files:
        if fi.binary:
            continue
        _safe(f"classify {fi.rel}", filetypes.classify, fi)
        tokens = _safe(f"lex {fi.rel}", lexers.lex, fi, default=[]) or []
        cands += _safe(f"generate {fi.rel}", candidates.generate, fi, tokens, default=[]) or []
    for i, c in enumerate(cands):
        c.id = i
    return cands


def detect(files: list[FileInfo], deadline: Deadline, judge=None) -> list[MaskSpan]:
    from . import cluster as cluster_mod, decide, profile as profile_mod, rules
    by_rel = {f.rel: f for f in files}
    cands = gather(files)
    prof = _safe("profile", profile_mod.build, files) or RepoProfile()

    client = None
    if judge is None:
        from . import mellum
        client = _safe("mellum client", mellum.Client, deadline)
        if client is not None and client.enabled:
            policy = _safe("policy text", profile_mod.policy_text, files, default="") or ""
            data = _safe("profile call", mellum.extract_profile, client, policy) if policy.strip() else None
            if data:
                _safe("profile merge", profile_mod.merge_llm, prof, data, files)

    rules.classify(cands, by_rel, prof)
    hard = [c for c in cands if c.tier == "H"]
    clusters = _safe("cluster", cluster_mod.build, hard, by_rel, default=None)
    if clusters is None:  # every hard candidate stays undecided -> fail closed in decide.finalize
        clusters = []

    verdicts, extras = {}, []
    if judge is not None:
        verdicts = _safe("judge", judge, clusters, cands, by_rel, prof, default={}) or {}
    elif client is not None and client.enabled and clusters:
        res = _safe("mellum judge", mellum.judge, client, clusters, cands, by_rel, prof)
        if res is not None:
            verdicts, extras = res.verdicts, res.extras
    log(f"candidates={len(cands)} hard={len(hard)} clusters={len(clusters)} verdicts={len(verdicts)} "
        f"t={deadline.elapsed():.1f}s")
    return decide.finalize(cands, clusters, verdicts, extras, by_rel, prof)
