"""Glue for phases 0-2: files -> candidates -> verdicts -> MaskSpans. Every stage degrades instead of raising.

``detect`` returns a ``DetectResult``: the outcome (``completed`` | ``failed``; ``timed_out`` is set by the
caller when the worker misses its deadline), the spans found so far and the set of files whose detection did
not finish (a generator / lexer / classifier error confined to them, or every text file after a stage that
covers the whole repo failed). Only a file that is NOT in ``unfinished`` may count "no spans" as a finding;
the caller runs its local fallback scanner on the others.
"""
from __future__ import annotations

import time

from collections import defaultdict
from dataclasses import dataclass, field

from .model import FileInfo, MaskSpan, RepoProfile
from .util import Deadline, env, log

STRONG_KINDS = ("token", "private_key", "url_cred", "credential")


@dataclass
class DetectResult:
    outcome: str = "completed"                               # completed | failed | timed_out
    spans: list = field(default_factory=list)                # list[MaskSpan], possibly partial
    unfinished: set = field(default_factory=set)             # rels without a finished detection
    stages_failed: list = field(default_factory=list)        # stage names, for logs only


def _safe(what: str, fn, *args, default=None):
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001  never let a value reach a traceback
        log(f"{what} failed: {type(exc).__name__}", "warn")
        return default


def _try(fn, *args):
    """(ok, result). Never raises."""
    try:
        return True, fn(*args)
    except Exception as exc:  # noqa: BLE001
        return False, type(exc).__name__


def gather(files: list[FileInfo], failed: set | None = None) -> list:
    """Phase 1 for all text files. Candidate ids are assigned here, in stable file order.

    ``failed`` (optional) collects the rels whose type detection, lexing or candidate generation raised.
    Each file's lexer token spans are stored in ``FileInfo.token_spans`` (sorted (start, end))."""
    from . import candidates, filetypes, lexers
    cands = []
    for fi in files:
        if fi.binary:
            continue
        bad = []
        ok, err = _try(filetypes.classify, fi)
        if not ok:
            bad.append(("classify", err))
        ok, tokens = _try(lexers.lex, fi)
        if not ok:
            bad.append(("lex", tokens))
            tokens = []
        tokens = tokens or []
        try:
            fi.token_spans = sorted((t.start, t.end) for t in tokens if t.end > t.start)
        except Exception:  # noqa: BLE001
            fi.token_spans = []
        ok, got = _try(candidates.generate, fi, tokens)
        if not ok:
            bad.append(("generate", got))
            got = []
        cands += got or []
        if bad:
            log(f"gather: {','.join(f'{s}={e}' for s, e in bad)} for {fi.rel}", "warn")
            if failed is not None:
                failed.add(fi.rel)
    for i, c in enumerate(cands):
        c.id = i
    return cands


def _import_rules():
    from . import rules
    return rules


def _reset(c) -> None:
    c.features, c.evidence = {}, []
    c.tier, c.verdict, c.verdict_source = "", "UNDECIDED", ""


def _classify(rules, cands, by_rel, prof, unfinished: set, stages: list) -> list:
    """rules.classify for all candidates; on an error retried file by file. A file whose classification
    still fails keeps only its strong-kind candidates (masked fail-closed) and is marked unfinished."""
    ok, err = _try(rules.classify, cands, by_rel, prof)
    if ok:
        return cands
    log(f"rules.classify failed ({err}): retrying per file", "error")
    stages.append("rules")
    per_file = defaultdict(list)
    for c in cands:
        per_file[c.file].append(c)
    kept = []
    for rel, lst in per_file.items():
        for c in lst:
            _reset(c)
        ok, _err = _try(rules.classify, lst, by_rel, prof)
        if not ok:
            unfinished.add(rel)
            for c in lst:
                _reset(c)
                strong = c.kind in STRONG_KINDS
                c.tier, c.verdict, c.verdict_source = ("S", "SECRET", "fail_closed") if strong else \
                    ("N", "SAFE", "fail_closed")
        kept += lst
    kept.sort(key=lambda c: c.id)
    return kept


AUDIT_S_PER_VALUE = 0.0008     # measured upper range of surrogate assignment + audit per masked value
AUDIT_DEFAULT_S = 25.0         # what the fixed reserve between finalisation and the hard deadline covers


def _reserve_audit_time(deadline: Deadline, n_values: int) -> None:
    """A repo with tens of thousands of values to mask needs more than the fixed 30 s for surrogates and
    audit: finalisation (and with it the last Mellum2 request) moves forward so that the output is written
    in time. A repo that misses the time limit loses every secret; a shorter Mellum2 phase only masks more."""
    need = n_values * AUDIT_S_PER_VALUE
    if need <= AUDIT_DEFAULT_S:
        return
    fin = max(time.monotonic() + 5.0, deadline.hard - need - 5.0)
    if fin < deadline.finalize_at:
        deadline.finalize_at = fin
        deadline.mellum_end = min(deadline.mellum_end, fin - 20.0)
        log(f"large repo: values={n_values}, finalisation moved to T0+{fin - deadline.t0:.0f}s", "warn")


def detect(files: list[FileInfo], deadline: Deadline, judge=None, progress: dict | None = None) -> DetectResult:
    """Never raises. ``progress`` (optional) receives ``cands`` and ``by_rel`` once classification is done,
    so a caller whose deadline expires can still mask the classified candidates fail-closed."""
    res = DetectResult()
    text_rels = {f.rel for f in files if not f.binary}
    try:
        from . import cluster as cluster_mod, decide, profile as profile_mod
        by_rel = {f.rel: f for f in files}
        cands = gather(files, res.unfinished)
        prof = _safe("profile", profile_mod.build, files)
        if prof is None:
            res.stages_failed.append("profile")
            prof = RepoProfile()

        client = None
        if judge is None:
            from . import mellum
            client = _safe("mellum client", mellum.Client, deadline)
            # The Mellum profile call is off by default: measured with the label oracle on a dev sample, its
            # "fictional people" marked real persons as fictional (name and address then stayed unmasked) and
            # its other fields changed nothing or cost decoys. The rule-based profile is used alone.
            if client is not None and client.enabled and env("GATEWAY_PROFILE_LLM", "0") == "1":
                policy = _safe("policy text", profile_mod.policy_text, files, default="") or ""
                data = _safe("profile call", mellum.extract_profile, client, policy) if policy.strip() else None
                if data:
                    _safe("profile merge", profile_mod.merge_llm, prof, data, files)

        ok, rules = _try(_import_rules)
        if ok:
            cands = _classify(rules, cands, by_rel, prof, res.unfinished, res.stages_failed)
        else:
            log(f"rules import failed ({rules}): every file unfinished", "error")
            res.stages_failed.append("rules")
            res.unfinished |= text_rels
            for c in cands:
                _reset(c)
                c.tier, c.verdict, c.verdict_source = ("S", "SECRET", "fail_closed") if c.kind in STRONG_KINDS \
                    else ("N", "SAFE", "fail_closed")
        if progress is not None:
            progress["by_rel"] = by_rel
            progress["cands"] = cands
        _reserve_audit_time(deadline, len({c.value for c in cands if c.tier in ("S", "H")}))

        hard = [c for c in cands if c.tier == "H"]
        clusters = _safe("cluster", cluster_mod.build, hard, by_rel, default=None)
        if clusters is None:  # every hard candidate stays undecided -> fail closed in decide.finalize
            res.stages_failed.append("cluster")
            clusters = []

        verdicts, extras = {}, []
        if judge is not None:
            verdicts = _safe("judge", judge, clusters, cands, by_rel, prof, default={}) or {}
        elif client is not None and client.enabled and clusters:
            r = _safe("mellum judge", mellum.judge, client, clusters, cands, by_rel, prof)
            if r is not None:
                verdicts, extras = r.verdicts, r.extras
        log(f"candidates={len(cands)} hard={len(hard)} clusters={len(clusters)} verdicts={len(verdicts)} "
            f"t={deadline.elapsed():.1f}s")
        if client is not None and client.enabled:
            log(f"mellum total tokens={client.usage_tokens} requests={client.requests} t={deadline.elapsed():.1f}s")

        status: dict = {}
        ok, spans = _try(decide.finalize, cands, clusters, verdicts, extras, by_rel, prof, status)
        if not ok:
            log(f"decide.finalize failed ({spans}): masking classified candidates fail-closed", "error")
            res.stages_failed.append("decide")
            ok, spans = _try(decide.emergency_spans, cands, by_rel)
            if not ok:
                spans = []
                res.unfinished |= text_rels
        elif status.get("degraded"):
            res.stages_failed.append("decide")
        res.spans = list(spans or [])
    except Exception as exc:  # noqa: BLE001  a stage outside the guards above: nothing is known to be finished
        log(f"detect failed ({type(exc).__name__}): every file unfinished", "error")
        res.stages_failed.append("detect")
        res.unfinished |= text_rels
    res.unfinished &= text_rels
    if res.unfinished:
        res.outcome = "failed"
    if res.stages_failed or res.unfinished:
        log(f"detect: outcome={res.outcome} unfinished={len(res.unfinished)} "
            f"stages_failed={','.join(res.stages_failed) or '-'}", "warn")
    return res
