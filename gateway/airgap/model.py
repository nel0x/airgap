"""AirGap shared data model + the module contract (spec: docs/airgap-spec-v1.md, section 5).

All offsets are indices into ``FileInfo.text`` (bytes decoded as UTF-8 with ``surrogateescape``).
A span never contains ``\\n`` or ``\\r``. Code must run on Python 3.12 (Docker) and newer.

MODULE CONTRACT - public functions every module must expose (signatures are binding):

  io.read_repo(src: Path) -> list[FileInfo]            rel/raw/text/binary/line_starts filled, sorted by rel
  io.write_file(dst: Path, rel: str, data: bytes) -> None
  io.write_mapping(path: Path, mapping: dict[str, str]) -> None      atomic, ensure_ascii=True, always written
  filetypes.classify(fi: FileInfo) -> None             sets fmt, lang, role, testvector, minified, restricted
  lexers.lex(fi: FileInfo) -> list[Token]              literal/comment/config/prose tokens, each within one line
  candidates.generate(fi: FileInfo, tokens: list[Token]) -> list[Candidate]
        per file, pure and picklable (may run in a process pool); id stays -1; identical spans deduplicated
        with merged ``generators``; never drops a candidate for plausibility (that is rules' job)
  profile.build(files: list[FileInfo]) -> RepoProfile  rule + statistics part, no network
  profile.policy_text(files: list[FileInfo]) -> str    policy sentences for the one Mellum profile call
  profile.merge_llm(profile: RepoProfile, data: dict, files: list[FileInfo]) -> None   only verbatim entities
  rules.classify(cands: list[Candidate], files: dict[str, FileInfo], profile: RepoProfile) -> None
        fills features, evidence, tier (S/N/H), verdict, verdict_source for every candidate
  cluster.build(hard: list[Candidate], files: dict[str, FileInfo]) -> list[Cluster]
        every tier-H candidate is in exactly one cluster (singletons allowed), sorted by priority desc
  mellum.Client(deadline: Deadline)                    .enabled is False without MELLUM_KEY; never raises
  mellum.extract_profile(client, policy_text: str) -> dict | None
  mellum.judge(client, clusters: list[Cluster], cands: list[Candidate], files: dict[str, FileInfo],
               profile: RepoProfile) -> JudgeResult    only clear verdicts are returned; missing = no verdict
  decide.finalize(cands, clusters, verdicts: dict[str, str], extras: list[tuple[str, int, str]],
                  files: dict[str, FileInfo], profile: RepoProfile) -> list[MaskSpan]
        fail-closed for clusters without verdict (env GATEWAY_UNASKED=mask|keep), propagation, conflicts
  spans.normalize(spans: list[MaskSpan], files: dict[str, FileInfo]) -> dict[str, list[MaskSpan]]
        per file: sorted, non-overlapping, merged, no newline, never cutting an escape sequence
  surrogates.Factory(files: list[FileInfo], seed: str | None = None)
        .assign(spans_by_file) -> None   sets MaskSpan.surrogate; one value <-> one surrogate repo-wide
        .tag(value: str, kind: str) -> str   tag-style fallback surrogate
  audit.apply(files: list[FileInfo], spans_by_file: dict[str, list[MaskSpan]], factory, deadline=None,
              report=None)
        -> tuple[dict[str, bytes], dict[str, str]]    output bytes per rel + mapping surrogate -> original,
        after post-conditions A1-A9 and their repairs; report["unprotected"] = files that lost masks
  restore.restore(src: Path, dst: Path, map_path: Path) -> None     offline, deterministic
  pipeline.detect(files, deadline, judge=None, progress=None) -> pipeline.DetectResult
        outcome (completed | failed | timed_out), spans, unfinished files; glue, see pipeline.py
  cli.main(argv=None) -> int ; cli.run_sanitize(src, dst, map_path, judge=None) -> dict
        ``judge(clusters, cands, files, profile) -> dict[cluster.key, 'SECRET'|'SAFE']`` replaces Mellum
        (used by the dev oracle); the gateway itself never reads labels.

Shared helpers live in util.py, word/domain lists in data/ (``data.load(name)``).
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

KINDS = ("credential", "token", "private_key", "url_cred", "ip", "cidr", "host", "email", "phone",
         "iban", "address", "person", "generic")
SYNTAX_ROLES = ("string_literal", "comment", "prose", "config_value", "url_part", "cli_arg", "identifier")
ENCODINGS = ("", "b64", "b64url", "hex", "charcodes", "escapes", "urlenc")
FORMATS = ("code", "json", "yaml", "toml", "ini", "env", "properties", "xml", "markdown", "csv", "log",
           "http", "conf", "dockerfile", "shell", "hcl", "text")
ROLES = ("docs", "test", "lockfile", "testvector", "minified", "data", "meta", "source")


@dataclass
class FileInfo:
    rel: str                      # posix path relative to the repo root
    raw: bytes
    text: str                     # raw.decode("utf-8", "surrogateescape")
    binary: bool = False          # binary files are copied unchanged but belong to the collision corpus
    line_starts: list[int] = field(default_factory=list)  # offset of the first char of each line
    fmt: str = "text"             # one of FORMATS
    lang: str = ""                # for fmt == "code": python, js, ts, java, go, ruby, php, c, cs, rust, kotlin, ...
    role: str = "source"          # one of ROLES
    testvector: bool = False
    minified: bool = False
    restricted: bool = False      # > 5 MB or lines > 20 000 chars: only G2, G5 (windowed) and G12 run
    token_spans: list = field(default_factory=list)  # sorted (start, end) of the lexer tokens, set by gather

    def line_of(self, offset: int) -> int:
        """1-based line number of a char offset."""
        return bisect.bisect_right(self.line_starts, offset) if self.line_starts else 1

    def line_span(self, line: int) -> tuple[int, int]:
        """(start, end) of a 1-based line, line terminator excluded."""
        start = self.line_starts[line - 1]
        end = self.line_starts[line] if line < len(self.line_starts) else len(self.text)
        while end > start and self.text[end - 1] in "\r\n":
            end -= 1
        return start, end

    def line_text(self, line: int) -> str:
        s, e = self.line_span(line)
        return self.text[s:e]


@dataclass
class Token:
    """Lexer output: the content of one literal / comment / config value / prose run, quotes excluded."""
    start: int
    end: int
    role: str                     # string_literal | comment | prose | config_value
    identifier: str = ""          # name the value is assigned or passed to, original spelling ("" if none)
    key_path: str = ""            # structural path for config formats, e.g. services.app.environment.DB_URL
    quote: str = ""               # '"', "'", "`", '"""', "'''" or "" for unquoted values
    raw: bool = False             # raw string: backslashes are literal
    group: str = ""               # shared id for the per-line pieces of one multi-line literal


@dataclass
class Candidate:
    file: str
    start: int
    end: int
    value: str                    # exact text of the span
    kind: str = "generic"         # one of KINDS
    generators: set[str] = field(default_factory=set)   # "G1" .. "G13"
    syntax_role: str = "string_literal"                 # one of SYNTAX_ROLES
    identifier: str = ""          # normalised lower-case identifier / key / field name
    key_path: str = ""
    line: int = 0                 # 1-based
    col: int = 0                  # 1-based
    line_text: str = ""
    decoded: str = ""             # decoded value for encoded forms
    encoding: str = ""            # one of ENCODINGS
    group: str = ""               # shared id for parts of a split or the body lines of a PEM block
    quote: str = ""               # literal context, copied from the Token ("" = unquoted)
    raw: bool = False
    id: int = -1                  # assigned by pipeline.detect
    features: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)        # (rule_name, points)
    tier: str = ""                # S (mask) | N (keep) | H (ask Mellum)
    verdict: str = "UNDECIDED"    # SECRET | SAFE | UNDECIDED
    verdict_source: str = ""      # rule | mellum | cluster | propagation | fail_closed


@dataclass
class RepoProfile:
    internal_zones: set[str] = field(default_factory=set)
    internal_hosts: set[str] = field(default_factory=set)
    public_exceptions: set[str] = field(default_factory=set)
    own_cidrs: set[str] = field(default_factory=set)
    own_ips: set[str] = field(default_factory=set)
    external_hosts: set[str] = field(default_factory=set)
    external_ips: set[str] = field(default_factory=set)
    fictional_people: set[str] = field(default_factory=set)
    org_domains: set[str] = field(default_factory=set)
    org_stems: set[str] = field(default_factory=set)


@dataclass
class Cluster:
    key: str                      # unique within the repo
    members: list[int]            # candidate ids
    representatives: list[int]    # up to 3 distinct-valued candidate ids shown to Mellum
    priority: float = 0.0
    verdict: str = "UNDECIDED"


@dataclass
class JudgeResult:
    verdicts: dict[str, str] = field(default_factory=dict)             # cluster.key -> SECRET | SAFE
    extras: list[tuple[str, int, str]] = field(default_factory=list)   # (file, line, value) from "+" lines
    usage_tokens: int = 0


@dataclass
class MaskSpan:
    file: str
    start: int
    end: int
    value: str                    # original text of the span
    kind: str = "generic"
    encoding: str = ""
    decoded: str = ""
    quote: str = ""               # literal context for the surrogate ("" = unquoted)
    raw: bool = False
    syntax_role: str = "string_literal"
    surrogate: str = ""           # set by surrogates.Factory.assign
    confirmed: bool = True        # False: masked only because no verdict exists (fail closed); limits A6 repeats
