"""Phase 0 repo profile (spec 6.3-6.5): which zones, hosts, addresses and people the repo itself calls
internal, public, external or invented.

Rule part: policy sentences from docs and comments, entities per clause, polarity from signal words
(negations first, then fictional > external > public > internal). Statistics part: organisation
domains and name stems. ``merge_llm`` adds Mellum's entities only when they occur verbatim in the repo and
no rule already placed them (the rule is closer to the docs).
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict

from . import features as F
from .model import FileInfo, RepoProfile
from .util import log

MAX_POLICY_CHARS = 12000          # ~3000 tokens
MAX_DOC_BYTES = 1_000_000
MAX_SCAN_CHARS = 2_000_000
DOC_EXT = (".md", ".markdown", ".rst", ".txt", ".adoc", ".asciidoc", ".org", ".wiki")
DOC_NAMES = ("readme", "network", "infra", "infrastructure", "security", "contributing", "ops", "runbook",
             "architecture", "hosts", "deploy", "deployment", "notes", "policy", "privacy", "data")

# ---- signal words (EN + DE) ------------------------------------------------------------------------------
NEG_PUBLIC = re.compile(
    r"\b(?:not|never|none of (?:these|them|those)\s+(?:is|are)|nothing (?:here )?is|isn't|aren't|is not|are not)"
    r"\s+(?:publicly\s+|directly\s+)?(?:reachable|accessible|exposed|public|routable|visible)"
    r"(?:\s+(?:from|on|to)\s+(?:the\s+)?(?:internet|outside|public|web))?"
    r"|\bnicht\s+(?:öffentlich|erreichbar|von außen|aus dem internet)\w*"
    r"|\bonly\s+(?:reachable|accessible|available)\s+(?:from|via|inside|through|over|within)\b"
    r"|\bbehind\s+(?:the|our)\s+(?:vpn|firewall|nat)\b|\binternal[- ]only\b|\bunreachable\b", re.I)
FICTIONAL = re.compile(
    r"\bmade[- ]up\b|\binvented\b|\bfictional\b|\bfictitious\b|\bnot real\b|\bnot actual\b|\bfake\b"
    r"|\bdummy\b|\btest (?:data|customers?|users?|persons?|people|accounts?|records?|contacts?)\b"
    r"|\bsample (?:data|customers?|users?|people|persons?)\b|\bdemo (?:users?|customers?|data)\b"
    r"|\bplaceholder\b|\berfunden\w*|\bfiktiv\w*|\btestdaten\b|\btestperson\w*|\btestkund\w*"
    r"|\bnicht echt\w*|\bkeine echten\b|\bbeispiel(?:person|kund|daten)\w*|\bno real\b", re.I)
EXTERNAL = re.compile(
    r"\bexternal\b|\brun by others\b|\bthird[- ]party\b|\bthey (?:operate|run|own|host|manage)\b|\btheir\b"
    r"|\boperated by\b|\bhosted by\b|\bnot ours\b|\bnot our\b|\bpartners?\b|\bvendors?\b|\bproviders?\b"
    r"|\bwebhooks?\b|\bmirrors?\b|\bmirrored\b|\bntp\b|\btime (?:server|from|source)\b|\brelays?\b"
    r"|\bupstream\b|\bsaas\b|\bgo(?:es)? through\b|\bextern\w*|\bfremd\w*|\bdrittanbieter\w*"
    r"|\bdienstleister\w*|\bgehört nicht uns\b|\bresolvers?\b|\bpublic dns\b|\bcdn\b", re.I)
PUBLIC = re.compile(
    r"\bpublic(?:ly)?\b|\bexceptions?\b|\breachable from the internet\b|\bwebsite\b|\bweb site\b"
    r"|\bstatus page\b|\bhomepage\b|\blanding page\b|\bmarketing site\b|\böffentlich\w*|\bausnahme\w*"
    r"|\bmeant to be reachable\b|\binternet[- ]facing\b", re.I)
INTERNAL = re.compile(
    r"\binternal\b(?! (?:api|function|method|use|error|state|class|helper)s?\b)"
    r"|\bprivate (?:zone|network|subnet|address(?:es)?|range|hosts?|ips?|dns|domain|cloud|cluster|registry|"
    r"endpoints?|servers?|block|lan|vlan)\b|\bintranet\b|\bbelongs? to us\b|\bbelong to us\b|\bours\b"
    r"|\bour (?:own )?(?:servers?|machines?|hosts?|network|infrastructure|infra|zone|data ?cent(?:er|re)"
    r"|address(?:es)?|block|range|ips?|subnet|nodes?|boxes|cluster|vms?)\b|\baddress (?:block|range)\b"
    r"|\bvpn\b|\bbastion\b|\bjump ?host\b|\bon[- ]prem\w*|\bintern\b|\bprivat\w*|\beigene[nmrs]?\b"
    r"|\bgehör(?:t|en) uns\b|\bunser\w*|\bself[- ]hosted\b|\bwe (?:run|operate|own|host)\b"
    r"|\bprod(?:uction)? (?:runs|hosts?|servers?)\b|\bnot reachable\b", re.I)
GENERIC_LOCAL = re.compile(r"\b(?:local(?:ly)?|docker|localhost|loopback|default|example|e\.g\.|for instance"
                           r"|placeholder)\b", re.I)
ZONE_WORD = re.compile(r"\b(?:zone|domain|subdomain|zone file|dns zone|domäne|tld)\b", re.I)

RE_CIDR = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})(?![\d.])")
RE_IP = re.compile(r"(?<![\d./])(\d{1,3}(?:\.\d{1,3}){3})(?![\d/]|\.\d)")
RE_DOMAIN = re.compile(r"(?<![\w@.-])(?:\*\.)?((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}"
                       r"[A-Za-z]{2,24})(?![\w-])")
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})")
RE_NAME = re.compile(r"\b([A-ZÄÖÜ][a-zäöüß]{1,20}(?:-[A-ZÄÖÜ][a-zäöüß]{1,20})?)\s+"
                     r"([A-ZÄÖÜ][a-zäöüß]{1,24}(?:-[A-ZÄÖÜ][a-zäöüß]{1,24})?)\b")
RE_TOKENS = re.compile(r"(?<![\w.@%+-])[\w.@%+-]*\.[A-Za-z][\w.@%+-]*")
SIGNAL_ANY = re.compile("|".join(p.pattern for p in (NEG_PUBLIC, FICTIONAL, EXTERNAL, PUBLIC, INTERNAL)),
                        re.I)
COMMENT_START = re.compile(r"\s*(?:#|//|/\*|\*|--|;|<!--|rem\b|%)", re.I)
ORG_SUFFIX = re.compile(r"-(?:corp|corporate|internal|intern|ops|int|prod|production|stg|staging|dev|cloud"
                        r"|systems|group|gmbh|ag|inc|ltd|llc|labs|tech|net|online|services|it|infra|hq"
                        r"|global|de|eu|io|app|apps|mail|web|data|cdn)$")

STAT_TLDS = frozenset("com net org io de at ch nl be fr it es pl cz se no dk fi uk eu us ca au jp cn co ai "
                      "app dev cloud systems tech online site biz me tv ly sh gg info zone network services "
                      "solutions digital agency group company global world space xyz top club store shop "
                      "internal corp local lan intranet".split())
FIELDS = ("internal_zones", "internal_hosts", "public_exceptions", "own_cidrs", "own_ips", "external_hosts",
          "external_ips", "fictional_people", "org_domains", "org_stems")


# ----------------------------------------------------------------------------------------------------------
# document units
# ----------------------------------------------------------------------------------------------------------

def _is_doc(fi: FileInfo) -> bool:
    if fi.binary or len(fi.raw) > MAX_DOC_BYTES or getattr(fi, "testvector", False):
        return False
    rel = fi.rel.lower()
    name = rel.rsplit("/", 1)[-1]
    if getattr(fi, "fmt", "") == "markdown" or getattr(fi, "role", "") == "docs":
        return True
    if name.endswith(DOC_EXT):
        return True
    return any(name.startswith(d) for d in DOC_NAMES) and "." not in name.lstrip(".")


def _units(fi: FileInfo):
    """Yield (kind, text) for a doc file: heading | item | para."""
    para: list[str] = []
    for raw in fi.text.splitlines():
        line = raw.strip()
        if len(line) > 2000:
            line = line[:2000]
        if not line:
            if para:
                yield "para", " ".join(para)
                para = []
            continue
        if line.startswith("#") or re.match(r"={3,}|-{3,}\Z", line):
            if para:
                yield "para", " ".join(para)
                para = []
            yield "heading", line.lstrip("#").strip()
            continue
        if re.match(r"(?:[-*+•]|\d{1,3}[.)])\s+", line) or line.startswith("|"):
            if para:
                yield "para", " ".join(para)
                para = []
            yield "item", line
            continue
        para.append(line)
    if para:
        yield "para", " ".join(para)


def _comment_units(fi: FileInfo):
    if fi.binary or len(fi.raw) > MAX_DOC_BYTES or getattr(fi, "minified", False):
        return
    for line in fi.text.splitlines():
        if len(line) > 1000 or not COMMENT_START.match(line):
            continue
        if SIGNAL_ANY.search(line):
            yield "comment", COMMENT_START.sub("", line, count=1).strip(" */->")


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9`*(\[\"'])", text) if s.strip()]


def _signals(text: str) -> set[str]:
    t = text
    sig = set()
    t2, n = NEG_PUBLIC.subn(" ", t)
    if n:
        sig.add("internal")
    if FICTIONAL.search(t2):
        sig.add("fictional")
    if EXTERNAL.search(t2):
        sig.add("external")
    if PUBLIC.search(t2):
        sig.add("public")
    if INTERNAL.search(t2):
        sig.add("internal")
    if GENERIC_LOCAL.search(t2):
        sig.add("generic")
    return sig


_POL_RANK = {"external": 0, "public": 1, "internal": 2, "generic": 3}


def _signal_positions(text: str) -> list[tuple[int, int, str]]:
    """(start, end, polarity) of every signal word in a clause; negated 'reachable' counts as internal."""
    out = [(m.start(), m.end(), "internal") for m in NEG_PUBLIC.finditer(text)]
    masked = NEG_PUBLIC.sub(lambda m: " " * len(m.group(0)), text)
    for rx, pol in ((EXTERNAL, "external"), (PUBLIC, "public"), (INTERNAL, "internal"), (GENERIC_LOCAL, "generic")):
        out += [(m.start(), m.end(), pol) for m in rx.finditer(masked)]
    return out


def _nearest(sigpos: list[tuple[int, int, str]], s: int, e: int) -> str:
    """Polarity of the signal closest to an entity (signals after it count 1.3x their distance)."""
    best, best_d = "", None
    for a, b, pol in sigpos:
        d = (s - b) if b <= s else (a - e) * 1.3 if a >= e else 0
        key = (d, _POL_RANK[pol])
        if best_d is None or key < best_d:
            best, best_d = pol, key
    return best


def _net_polarity(sig: set[str]) -> str:
    for p in ("external", "public", "internal"):
        if p in sig:
            if p == "internal" and "generic" in sig and not ({"external", "public"} & sig):
                return "generic"
            return p
    return "generic" if "generic" in sig else ""


# ----------------------------------------------------------------------------------------------------------
# entity extraction
# ----------------------------------------------------------------------------------------------------------

def _generic_net(net) -> bool:
    if net.version == 4:
        if net.prefixlen <= 8:
            return True
        generic = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                   "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "100.64.0.0/10", "224.0.0.0/4")
        return str(net) in generic or any(
            net.subnet_of(ipaddress.ip_network(g)) for g in ("127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24",
                                                             "203.0.113.0/24"))
    return net.prefixlen <= 16


def _generic_ip(ip) -> bool:
    return (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
            or any(ip in ipaddress.ip_network(g) for g in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
            or str(ip) in ("255.255.255.255",))


def _host_ok(h: str) -> bool:
    return bool(F.RE_HOSTNAME.match(h)) and F.valid_tld(h) and not F.looks_like_filename(h) and \
        h.split(".")[0] not in ("com", "org", "net", "io", "de")


class _Acc:
    def __init__(self):
        self.pol: dict[tuple[str, str], Counter] = defaultdict(Counter)   # (type, entity) -> polarity counts
        self.zone_hint: set[str] = set()
        self.people: set[str] = set()
        self.sentences: list[tuple[int, str]] = []

    def add(self, typ: str, ent: str, pol: str):
        if pol:
            self.pol[(typ, ent)][pol] += 1


def _clause_entities(text: str):
    ents = []
    for m in RE_CIDR.finditer(text):
        ents.append(("cidr", m.group(1), m.start(1)))
    for m in RE_IP.finditer(text):
        ents.append(("ip", m.group(1), m.start(1)))
    for m in RE_DOMAIN.finditer(text):
        h = m.group(1).lower().rstrip(".")
        if _host_ok(h) and not re.fullmatch(r"[\d.]+", h):
            ents.append(("host", h, m.start(1)))
    return ents


def _process_text(acc: _Acc, text: str, inherited: str, first_names, fict: bool = False) -> str:
    """Process one unit (paragraph, item, comment). Returns the polarity to carry forward."""
    carry = inherited
    for sent in _sentences(text):
        ssig = _signals(sent)
        spol = _net_polarity(ssig) or carry
        for clause in re.split(r";\s+|\s+[—–]\s+", sent):
            csig = _signals(clause)
            cpol = _net_polarity(csig) or spol
            sigpos = _signal_positions(clause)
            for typ, ent, pos in _clause_entities(clause):
                acc.add(typ, ent, _nearest(sigpos, pos, pos + len(ent)) or cpol)
                if typ == "host":
                    near = clause[max(0, pos - 30): pos + len(ent) + 30]
                    if ZONE_WORD.search(near) or ("*." + ent) in clause:
                        acc.zone_hint.add(ent)
            if fict or "fictional" in csig or "fictional" in ssig:
                for m in RE_NAME.finditer(clause):
                    first, last = m.group(1), m.group(2)
                    # a surname that is also a word (Wolf, Fischer, Braun) still names the person when the
                    # surname list knows it; the sentence already says the people are made up
                    if first.lower() in first_names and (last.lower() not in F.wordlist("common_words")
                                                         or last.lower() in F.wordlist("last_names")):
                        acc.people.add(f"{first} {last}")
        if ssig - {"generic"}:
            carry = spol
    return carry


def _add_ip(prof: RepoProfile, typ: str, ent: str, pol: str):
    try:
        net = ipaddress.ip_network(ent, strict=False) if typ == "cidr" else None
        ip = ipaddress.ip_address(ent) if typ == "ip" else None
    except ValueError:
        return
    if pol == "internal":
        if net is not None and not _generic_net(net):
            prof.own_cidrs.add(str(net) if str(net) == ent else ent)
        elif ip is not None and not _generic_ip(ip):
            prof.own_ips.add(ent)
    elif pol in ("external", "public"):
        if (net is not None and not _generic_net(net)) or (ip is not None and not _generic_ip(ip)):
            prof.external_ips.add(ent)


def _rule_profile(files: list[FileInfo]) -> tuple[RepoProfile, _Acc]:
    prof = RepoProfile()
    acc = _Acc()
    first_names = F.wordlist("first_names")
    for fi in files:
        if _is_doc(fi):
            heading_pol, heading_fict, intro_pol = "", False, ""
            for kind, text in _units(fi):
                if kind == "heading":
                    hsig = _signals(text)
                    heading_pol, heading_fict, intro_pol = _net_polarity(hsig), "fictional" in hsig, ""
                    if SIGNAL_ANY.search(text):
                        acc.sentences.append((0, f"[{fi.rel}] # {text[:200]}"))
                    continue
                if kind == "item":
                    _process_text(acc, text, intro_pol or heading_pol, first_names, heading_fict)
                else:
                    out = _process_text(acc, text, heading_pol, first_names, heading_fict)
                    intro_pol = out if text.rstrip().endswith(":") else ""
                if SIGNAL_ANY.search(text):
                    acc.sentences.append((0, f"[{fi.rel}] {text[:600]}"))
        else:
            # code comments only feed the policy text for Mellum; their entities are too noisy for rules
            for _, text in _comment_units(fi):
                acc.sentences.append((1, f"[{fi.rel}] {text[:400]}"))
    public = F.wordlist("public_domains")
    # resolve polarity per entity: explicit exceptions beat internal, external beats public
    for (typ, ent), cnt in acc.pol.items():
        if typ == "host" and (F.registrable(ent) in public or ent in public):
            if "internal" in cnt and not ({"external", "public"} & set(cnt)):
                continue                     # a well-known public service is never one of our zones
        if "external" in cnt:
            pol = "external"
        elif "public" in cnt:
            pol = "public"
        elif "internal" in cnt:
            pol = "internal"
        else:
            continue
        if typ == "host":
            if pol == "internal":
                labels = ent.split(".")
                if ent in acc.zone_hint or len(labels) == 2 or F.registrable(ent) == ent:
                    prof.internal_zones.add(ent)
                else:
                    prof.internal_hosts.add(ent)
            elif pol == "public":
                prof.public_exceptions.add(ent)
            else:
                prof.external_hosts.add(ent)
        else:
            _add_ip(prof, typ, ent, pol)
    prof.fictional_people |= acc.people
    return prof, acc


# ----------------------------------------------------------------------------------------------------------
# statistics: organisation domains and stems
# ----------------------------------------------------------------------------------------------------------

def org_stem(reg: str) -> str:
    label = reg.split(".")[0]
    prev = None
    while prev != label:
        prev = label
        label = ORG_SUFFIX.sub("", label)
    return label


def _statistics(files: list[FileInfo], prof: RepoProfile) -> None:
    public = F.wordlist("public_domains") | F.wordlist("freemail")
    freemail = F.wordlist("freemail")
    count: Counter = Counter()
    email_count: Counter = Counter()
    nfiles: dict[str, set] = defaultdict(set)
    for fi in files:
        if fi.binary:
            continue
        text = fi.text if len(fi.text) <= MAX_SCAN_CHARS else fi.text[:MAX_SCAN_CHARS]
        for m in RE_TOKENS.finditer(text):
            tok = m.group(0).strip(".-_%+")
            if "@" in tok:
                local, _, dom = tok.rpartition("@")
                if not local or "@" in local:
                    continue
                dom = dom.lower()
                if not _host_ok(dom):
                    continue
                reg = F.registrable(dom)
                email_count[reg] += 1
                count[reg] += 1
                if len(nfiles[reg]) < 50:
                    nfiles[reg].add(fi.rel)
            else:
                h = tok.lower()
                if len(h) > 253 or "%" in h or "+" in h or "_" in h or not _host_ok(h):
                    continue
                url_ctx = text[max(0, m.start() - 3):m.start()] == "://"
                if not url_ctx and (h.count(".") < 2 or h.rsplit(".", 1)[-1] not in STAT_TLDS):
                    continue           # attribute chains and file names look like 2-label hosts
                reg = F.registrable(h)
                count[reg] += 1
                if len(nfiles[reg]) < 50:
                    nfiles[reg].add(fi.rel)

    def blocked(reg: str) -> bool:
        tld = reg.rsplit(".", 1)[-1]
        return (reg in public or tld in ("example", "test", "invalid", "localhost", "local")
                or reg.split(".")[0] in ("example", "localhost"))

    external_regs = {F.registrable(h) for h in prof.external_hosts | prof.public_exceptions}
    internal_regs = {F.registrable(h) for h in prof.internal_zones | prof.internal_hosts}
    org = set()
    for reg, n in count.items():
        if blocked(reg) or reg in freemail:
            continue
        if reg in internal_regs or (email_count[reg] >= 1 and n >= 2 and reg not in external_regs):
            org.add(reg)
    stems = {org_stem(r) for r in org}
    stems = {s for s in stems if len(s) >= 3}
    # a stem seen under three or more registrable domains is the organisation as well
    by_stem: dict[str, set] = defaultdict(set)
    for reg in count:
        if not blocked(reg):
            by_stem[org_stem(reg)].add(reg)
    for s, regs in by_stem.items():
        if len(s) >= 4 and len(regs) >= 3 and not regs <= external_regs:
            stems.add(s)
    for reg in count:
        if not blocked(reg) and org_stem(reg) in stems and reg not in external_regs:
            org.add(reg)
    prof.org_domains |= org
    prof.org_stems |= stems


# ----------------------------------------------------------------------------------------------------------
# public API
# ----------------------------------------------------------------------------------------------------------

def build(files: list[FileInfo]) -> RepoProfile:
    try:
        prof, _ = _rule_profile(files)
    except Exception as exc:  # noqa: BLE001
        log(f"profile rules failed: {type(exc).__name__}", "warn")
        prof = RepoProfile()
    try:
        _statistics(files, prof)
    except Exception as exc:  # noqa: BLE001
        log(f"profile statistics failed: {type(exc).__name__}", "warn")
    log(f"profile zones={len(prof.internal_zones)} hosts={len(prof.internal_hosts)} "
        f"exceptions={len(prof.public_exceptions)} own_nets={len(prof.own_cidrs) + len(prof.own_ips)} "
        f"external={len(prof.external_hosts) + len(prof.external_ips)} people={len(prof.fictional_people)} "
        f"org_domains={len(prof.org_domains)}", "debug")
    return prof


def policy_text(files: list[FileInfo]) -> str:
    """Policy sentences for the single Mellum profile call, docs first, at most ~3000 tokens."""
    try:
        _, acc = _rule_profile(files)
    except Exception:  # noqa: BLE001
        return ""
    out, size, seen = [], 0, set()
    for _, s in sorted(acc.sentences, key=lambda x: x[0]):
        if s in seen:
            continue
        seen.add(s)
        if size + len(s) + 1 > MAX_POLICY_CHARS:
            break
        out.append(s)
        size += len(s) + 1
    return "\n".join(out)


def profile_summary(prof: RepoProfile, limit: int = 1200) -> str:
    """Short context block for Mellum prompts (<= ~300 tokens)."""
    parts = []
    for name, label in (("internal_zones", "internal zones"), ("internal_hosts", "internal hosts"),
                        ("public_exceptions", "public exceptions"), ("own_cidrs", "own networks"),
                        ("own_ips", "own IPs"), ("external_hosts", "external hosts"),
                        ("external_ips", "external IPs"), ("fictional_people", "fictional people")):
        vals = sorted(getattr(prof, name))
        if vals:
            parts.append(f"{label}: {', '.join(vals[:12])}")
    s = " | ".join(parts)
    return s[:limit]


def _norm_list(x) -> list[str]:
    if isinstance(x, str):
        x = [x]
    if not isinstance(x, (list, tuple, set)):
        return []
    out = []
    for e in x:
        if isinstance(e, str):
            e = e.strip().strip("`'\"").strip()
            if e.startswith("*."):
                e = e[2:]
            if e and "\n" not in e and len(e) <= 200:
                out.append(e)
    return out


def merge_llm(profile: RepoProfile, data: dict, files: list[FileInfo]) -> None:
    """Add Mellum's entities that occur verbatim in the repo and that no rule has placed already."""
    if not isinstance(data, dict):
        return
    texts = [f.text for f in files if not f.binary]
    lower_texts = None
    known: set[str] = set()
    for name in FIELDS:
        known |= {e.lower() for e in getattr(profile, name)}

    def verbatim(e: str, ci: bool) -> bool:
        nonlocal lower_texts
        if not ci:
            return any(e in t for t in texts)
        if lower_texts is None:
            lower_texts = [t.lower() for t in texts]
        el = e.lower()
        return any(el in t for t in lower_texts)

    added = 0
    for name in FIELDS[:8]:
        for e in _norm_list(data.get(name)):
            if e.lower() in known:
                continue          # the rule closer to the docs wins
            if name in ("own_cidrs", "own_ips", "external_ips"):
                try:
                    obj = ipaddress.ip_network(e, strict=False) if "/" in e else ipaddress.ip_address(e)
                except ValueError:
                    continue
                if name == "own_cidrs" and (not isinstance(obj, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                                            or _generic_net(obj)):
                    continue
                if name == "own_ips" and (isinstance(obj, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                                          or _generic_ip(obj)):
                    continue
                if not verbatim(e, False):
                    continue
            elif name == "fictional_people":
                if len(e.split()) < 2 or not verbatim(e, False):
                    continue
            else:
                e = e.lower().rstrip(".")
                if not _host_ok(e) or not verbatim(e, True):
                    continue
            getattr(profile, name).add(e)
            known.add(e.lower())
            added += 1
    log(f"profile merge added={added}", "debug")
