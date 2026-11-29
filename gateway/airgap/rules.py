"""Phase 2 classification (spec 8.1-8.6): hard SAFE rules, hard SECRET rules, evidence points, routing
into tier S (mask), N (keep) or H (ask Mellum), and the domain decisions for IPs, hosts and PII.

Phase 2 is balanced: precision weighs as much as recall, so ordinary code text ends in tier N cheaply and
only the real grey zone goes to tier H. Points are hand-set starting values from spec 8.5 (no fitting).
``classify`` never raises; a candidate whose rules crash is routed to tier H (fail closed later).
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import urllib.parse
from collections import Counter, defaultdict

from . import features as F
from .model import Candidate, FileInfo, RepoProfile
from .util import log

S_MIN = 6        # sum >= 6 -> tier S
N_MAX = 0        # sum <= 0 -> tier N
HOMOGENEOUS_MIN = 20

DOMAIN_KINDS = ("ip", "cidr", "host", "email", "phone", "iban", "address", "person")
# SAFE rules that beat every SECRET rule (spec 8.1 / 8.9: placeholder and public example win)
STRONG_SAFE = frozenset({"placeholder", "placeholder_default", "key_reference", "algorithm_name", "example", "low_complexity", "password_hash", "encrypted",
                         "public_key", "public_token", "harmless_decoded"})
# SECRET rules that beat the remaining ("soft") SAFE rules
STRUCTURAL_SECRET = frozenset({"token_format", "private_key", "url_password", "basic_auth", "bearer",
                               "decoded_token", "scrambled_list"})

LOCAL_DEFAULT_IPS = frozenset({"10.0.0.1", "192.168.0.1", "192.168.1.1", "172.17.0.1", "10.0.2.2",
                               "10.0.2.15", "172.17.0.2", "192.168.99.100", "192.168.49.2", "10.96.0.1",
                               "10.96.0.10", "172.18.0.1", "192.168.65.1"})
WELL_KNOWN_PUBLIC_IPS = frozenset({"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                                   "208.67.222.222", "208.67.220.220", "4.2.2.2", "4.2.2.1"})
GENERIC_NETS = frozenset({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "0.0.0.0/0", "127.0.0.0/8",
                          "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "::/0", "fc00::/7", "fe80::/10",
                          "::1/128", "240.0.0.0/4", "255.255.255.255/32"})
DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                   "2001:db8::/32"))
PLACEHOLDER_PEOPLE = frozenset({"john doe", "jane doe", "john roe", "jane roe", "richard roe", "max mustermann",
                                "erika mustermann", "maria musterfrau", "otto normalverbraucher", "john smith",
                                "jane smith", "joe bloggs", "john q public", "max muster", "test user",
                                "erika musterfrau", "hans muster", "jean dupont", "mario rossi"})

RE_PRIVATE_CLOUD = re.compile(
    r"\.rds\.amazonaws\.com$|\.cache\.amazonaws\.com$|^vpc-[\w-]+\.[\w.-]*es\.amazonaws\.com$"
    r"|\.redshift(?:-serverless)?\.amazonaws\.com$|\.privatelink\.|\.internal$|\.svc\.cluster\.local$"
    r"|\.cluster\.local$|\.c\.[\w-]+\.internal$|\.docdb\.amazonaws\.com$|\.mq\.[\w-]+\.amazonaws\.com$"
    r"|\.kafka\.[\w-]+\.amazonaws\.com$|\.database\.windows\.net$|\.redis\.cache\.windows\.net$"
    r"|\.privatelink\.|\.vpce\.amazonaws\.com$")
# monitoring.rds.amazonaws.com in an IAM trust policy names the AWS service itself; a database or cache endpoint
# always carries an instance name, an account hash and a region (db1.abc123.eu-west-1.rds.amazonaws.com)
RE_AWS_SERVICE_PRINCIPAL = re.compile(r"[a-z0-9-]+\.(?:rds|cache|docdb|redshift|redshift-serverless)\.amazonaws\.com")
# .int is the public TLD of treaty organisations (www.itu.int), not a private suffix; api.int.acme.com still
# counts through INTERNAL_LABELS
RE_INTERNAL_SUFFIX = re.compile(r"\.(?:internal|local|lan|corp|intranet|intra|home\.arpa|priv|private"
                                r"|localdomain)$")
INTERNAL_LABELS = frozenset({"int", "intra", "intranet", "internal", "intern", "corp", "priv", "private"})
ENV_LABELS = frozenset({"prod", "production", "prd", "stg", "staging", "stage", "preprod", "uat", "qa",
                        "dev", "sandbox"})
RE_LOCAL_SUFFIX = re.compile(r"\.(?:local|lan|localdomain|home\.arpa|private|priv)$")
PROD_LABELS = frozenset({"prod", "production", "prd", "stg", "staging", "stage", "preprod", "uat", "live"})
WELL_KNOWN_INTERNAL_NAMES = frozenset({"metadata.google.internal", "host.docker.internal", "gateway.docker.internal",
                                       "kubernetes.default.svc.cluster.local", "kubernetes.default.svc",
                                       "host.containers.internal"})
RE_AWS_KEY_ID_SHAPE = re.compile(r"[A-Z][A-Z0-9]{19,20}")
# words that make a host name a stand-in in docs and tests (https://your.server.url, http://host.fake.tld)
STANDIN_HOST_TOKENS = frozenset({"url", "uri", "host", "hostname", "server", "your", "my", "tld", "foo", "bar",
                                 "baz", "placeholder", "invalid", "localhost", "local"})
COMMON_GTLDS = frozenset("com net org io dev app cloud systems tech online site biz info services network "
                         "solutions digital group company global zone ai co".split())

RE_PROSE_SIG = re.compile(
    r"(?i)\b(?:pass(?:word|wd|wort|code|phrase)?|pw|pwd|kennwort|login|log ?in|logon|sign ?in|unlock"
    r"|(?:pin|access|door|entry|security|verification|backup|recovery|unlock|login|auth)[ _-]?codes?"
    r"|pin|creds?|credentials?|secrets?|tokens?|keys?|api[ _-]?key|rotate|rotated|remove before|todo remove"
    r"|zugang\w*|anmeld\w*|mot de passe|contraseña|пароль|auth\w*|bearer|basic|vault|sesame|access|sudo"
    r"|ssh|account|user ?/ ?pass)\b")
RE_EXAMPLE_CTX = re.compile(r"(?i)\b(?:not a real|not real|fake|dummy|example|sample|docs? example|vendor docs"
                            r"|placeholder|for illustration|illustrative|beispiel)\b")
RE_FICTIONAL_CTX = re.compile(r"(?i)\b(?:made[- ]up|fictional|fictitious|invented|test (?:customer|user|person)"
                              r"|demo (?:customer|user)|not real|fake|example (?:customer|user|person)"
                              r"|erfunden|fiktiv|testkunde|testperson)\b")
RE_LICENSE = re.compile(r"(?i)copyright|\(c\)\s*\d{4}|©|spdx-license|licensed under|all rights reserved"
                        r"|\bauthors?\b\s*[:=]|@author\b|maintainer")
RE_ADDRESS_HINT = re.compile(r"(?i)\b(?:str\.|straße|strasse|weg|allee|platz|gasse|ring|street|road|avenue|lane)"
                             r"\s*\d+|\b\d{5}\s+[A-ZÄÖÜ][a-zäöüß]+")
RE_PERSON_CTX = re.compile(r"(?i)on[- ]?call|contact|kontakt|owner|customer|kunde|client|ship(?:ping)? to|versand"
                           r"|send (?:it )?to|sent to|attn\b|c/o\b|z\. ?hd\.|adresse|address"
                           r"|liefer|deliver|ansprechpartner|patient|employee|mitarbeiter|bewerber|applicant"
                           r"|phone|mobile|handy|tel\b|telefon|e-?mail|mail to|escalat|responsible|verantwortlich"
                           r"|assignee|reviewer|signed|account holder|kontoinhaber|recipient|empfänger")
RE_HOME_CTX = re.compile(r"(?i)\bhome\b|privat|wohn|residen|ship(?:ping)? to|deliver|liefer|customer|kunde"
                         r"|billing address|rechnungsadresse|patient")
RE_OFFICE_CTX = re.compile(r"(?i)office|reception|\bhq\b|headquarter|firmensitz|büro|campus|empfang|head office"
                           r"|registered address|impressum|company address")
RE_IP_INTERNAL_SIG = re.compile(r"(?i)bastion|\bprod\b|production|\bour\b|gateway|\bvpn\b|office|jump|internal"
                                r"|egress|on-?prem|datacenter|\bintern\b|private|allowlist|whitelist")
RE_IP_EXTERNAL_SIG = re.compile(r"(?i)webhook|\bntp\b|relay|partner|mirror|\bdns\b|resolver|\btime\b|upstream"
                                r"|github|\bcdn\b|external|vendor|provider|third[- ]party|public dns|google|"
                                r"cloudflare")
RE_VERSION_CTX = re.compile(r"(?i)(?:version|\bver\b|release|\bv|build|oid|firmware|kernel|python|node|"
                            r"package|dependency|semver|section|sect|chapter|rfc\d*|§|#|appendix|figure|table|"
                            r"step|clause|paragraph)[\s:=\"'`@vV.-]*$")
RE_ID_CTX = re.compile(r"(?i)\b(?:id|ids|uuid|guid|request|trace|tracing|span|correlation|x-request-id|"
                       r"x-correlation-id|tenant|project|instance|device|message|order|transaction|event|"
                       r"session|build|run|job|object|resource|record|entity|user|account|customer)\b")
RE_ENV_REF = re.compile(r"(?:os\.environ|os\.getenv|getenv|process\.env|ENV\[|System\.getenv|"
                        r"Environment\.GetEnvironmentVariable|env\(|\$env:|secrets\.|vars\.)")
RE_CONNECT = re.compile(r"(?i)conn|login|logon|auth|signin|sign_in|session|client|open|bind|cred|\bdb|database"
                        r"|sql|postgres|psycopg|\bpg|redis|mongo|ftp|ssh|smtp|imap|ldap|basic|passw|secret"
                        r"|token|account|user|dial|engine|pool|mail")
RE_USERISH = re.compile(r"[a-z][a-z_-]{0,30}[a-z]\d{0,2}|[a-z]+[._-][a-z]+(?:[._-][a-z]+)*\d{0,2}|[a-z]{2,}")
RE_TEXT_WORD = re.compile(r"[\"'(«„“]?[^\W\d_]+(?:[-'’][^\W\d_]+)*[.,:;!?…)»“”\"']{0,3}")
UI_WORDS = frozenset("""
button btn label title message msg text error errors placeholder hint dialog tooltip prompt description
heading header caption notice warning info incorrect invalid wrong required remotely forgot reset show hide
confirm confirmation enter change changed update updated mismatch missing empty strength weak strong
""".split())
RE_TYPE_NAME = re.compile(r"(?i)[?!]?(?:string|str|number|int|integer|bool|boolean|any|object|void|null|undefined"
                          r"|bytes|byte\[\]|char\[\]|secretstr|securestring|text|varchar(?:\(\d+\))?)\??")
RE_CAMEL = re.compile(r"[a-z]{2,}(?:[A-Z][a-z0-9]*)+|[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+")
RE_CODE_IDENT = re.compile(r"[a-z]{2,}(?:[A-Z][a-z0-9]*)+|[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z0-9]+)+"
                           r"|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
RE_PROSE_ASSIGN = re.compile(r"(?:\bis|\bwas|\bist|\bwar|\bstill|\bbleibt|\bwith|\bmit|:|->|=>|=)\s*[`'\"]?$",
                             re.I)
# a comment line inside a multi-line string literal (a config or code template in a raw string, a heredoc, a
# docstring example): the value sits on that line after nothing but the comment marker and prose
RE_EMB_COMMENT_LINE = re.compile(r"\s*(?://+|#+|--|;+|/?\*+)\s+[^\W\d_]")
RE_PAIR_FIRST = re.compile(r"[`'\"]?\s+/\s+[`'\"]?[^\s/]")
RE_PAIR_SECOND = re.compile(r"[^\s/][`'\"]?\s+/\s+[`'\"]?$")
RE_PAIR_WITH = re.compile(r"[`'\"]([^`'\"\s]{1,40})[`'\"]\s+(?:with|mit)\s+[`'\"]$", re.I)
RE_IBAN = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}")
RE_OBFUSC_AT = re.compile(r"\s*(?:\[at\]|\(at\)|\{at\}|<at>|\sat\s|@)\s*", re.I)
RE_OBFUSC_DOT = re.compile(r"\s*(?:\[dot\]|\(dot\)|\{dot\}|<dot>|\sdot\s)\s*", re.I)
KEY_NAME_PARTS = frozenset({"pub", "public", "priv", "private", "cert", "raw", "der", "pem", "peer", "params"})
PLACEHOLDER_IPS = frozenset({"1.2.3.4", "4.3.2.1", "5.6.7.8", "1.2.3.5", "8.7.6.5", "11.22.33.44",
                             "123.123.123.123", "111.111.111.111", "12.34.56.78"})
SSH_KEY_TYPES = frozenset({"ssh-rsa", "ssh-ed25519", "ssh-dss", "ssh-ed448", "ecdsa-sha2-nistp256",
                           "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
                           "rsa-sha2-256", "rsa-sha2-512"})
RE_DIGEST_INSIDE = re.compile(r"(?:sha(?:1|224|256|384|512)|md5)[:-][0-9a-fA-F]{32,}|@sha256:", re.I)
RE_PEM_ARMOUR = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]{0,60}-----")
RE_KEY_BODY = re.compile(r"[A-Za-z0-9+/]{16,}")
# RFC 6750 b64token: the characters a bearer token can consist of
RE_B64TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")
RE_SCHEME_VALUE = re.compile(r"(?i)(?:bearer|basic|token|digest|apikey|api-key)\s+(\S{8,})\Z")
# base64 of "NTLMSSP\0" + message type 3 (AUTHENTICATE: user, domain and the NTLM response)
RE_NTLM_AUTH_MSG = re.compile(r"TlRMTVNTUAADAAAA[A-Za-z0-9+/]{24,}={0,2}\Z")
AUTH_SCHEMES = frozenset({"bearer", "basic", "token", "digest", "negotiate", "ntlm", "oauth", "oauth2",
                          "apikey", "hmac", "aws4-hmac-sha256"})
RE_SEQ_DIGITS = re.compile(r"0123456|1234567|2345678|3456789|9876543|8765432|7654321")
RE_CONTRAST_LEFT = re.compile(r"(?i)\b(?:not|nicht|instead of|rather than|statt|anstatt|except)\s+(?:the|die|der|das|our|unser\w*|at|an)?\s*\Z")
RE_ID_LEFT = re.compile(r"(?i)\b(?:request|req|trace|span|correlation|transaction|txn|message|msg|event|job|run|build"
                        r"|commit|object|order)[ _-]?ids?\s*[=:]\s*[\"'`]?\Z")
RE_HASH_NAME = re.compile(r"md5|sha(?:1|224|256|384|512)|hash|digest|checksum|bcrypt|hmac")
RE_TEST_TOKEN = re.compile(r"(?i)(?:^|[^a-z])(?:test|example|demo|dummy|fake|sample)(?:[^a-z]|$)")
RE_TRUNCATED = re.compile(r"(?:\.\.\.|…|\[\.\.\.\])\Z")
# the same ellipsis right after the value ("eyJhbGciOi..." cut before the dots) or in front of it ("...9f3a" shown
# from the end, "...defaults" spread into a list): a shortened display or code, never a whole credential
RE_ELIDED_RIGHT = re.compile(r"(?:\.\.\.|…|\[\.\.\.\])")
RE_ELIDED_LEFT = re.compile(r"(?:\.\.\.|…)\S")
# Windows security identifiers (S-1-5-21-<domain>-<rid>) name accounts and groups; they are printed by every
# directory tool and grant nothing. "Sid": "Stmt<digits>" is the label of a statement in an AWS policy.
RE_WINDOWS_SID = re.compile(r"S-1-\d{1,2}(?:-\d{1,10}){1,14}\Z")
RE_POLICY_STMT_ID = re.compile(r"(?i)stmt\d+\Z")
# a type name in a declaration: "class FooCmdlet : BaseType", "struct X : Proto", "extends Base", "implements I"
RE_BASE_TYPE_LEFT = re.compile(r"\b(?:class|struct|interface|record|enum)\s+\w+(?:<[^<>]*>)?\s*:\s*\Z"
                               r"|\b(?:extends|implements)\s+\Z")
# anti-forgery tokens rendered into a served page (<meta name="csrf-token">, hidden authenticity_token inputs)
RE_CSRF_NAME = re.compile(r"(?i)csrf|xsrf|authenticity")
# a Markdown link reference definition whose target is a relative path or an anchor ("[token-ttl]: config.md#ttl"):
# navigation inside the docs. Targets with a scheme or a query string can carry a key and stay with the URL rules.
RE_MD_LINK_DEF = re.compile(r"\s{0,3}\[[^\]]+\]:\s*[^\s:?=]+\s*\Z")
# ORACLE_SID / DB_SID name a database instance (its service name), not a session id
DB_SID_WORDS = frozenset(("oracle", "db", "database"))
RE_DB_SID_VALUE = re.compile(r"[A-Za-z][\w$#.-]{0,63}")      # one name, not "sid=x OTHER=y" read as one value
RE_ARN = re.compile(r"arn:aws[\w-]*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:")
RE_PLACEHOLDER_DEFAULT = re.compile(r"\$\{[A-Za-z_][\w.]*:[-=?+]?\Z")
RE_SEQ_LETTERS = re.compile(r"abcde|bcdef|cdefg|fghij|qwert|asdfg|zxcvb|12345")
# documentation placeholders built from the alphabet and counting runs (abc123xyz, 123abc): no hard SECRET route
RE_SEQ_PLACEHOLDER = re.compile(r"abc123|123abc|xyz123|123xyz")
# an item of a comma list that starts with a digit and has a letter with a digit after it (6c29, 3d4): neither a
# number (exponents and dimensions aside), nor a name, nor a quantity with a unit suffix
RE_LIST_SANDWICH = re.compile(r"[0-9]+[A-Za-z]+[0-9]")


# ----------------------------------------------------------------------------------------------------------
# profile helpers
# ----------------------------------------------------------------------------------------------------------

class Prof:
    """Pre-computed lookups over a RepoProfile."""

    def __init__(self, p: RepoProfile):
        low = lambda s: {x.lower().strip().lstrip("*.").rstrip(".") for x in s if isinstance(x, str) and x}
        self.p = p
        self.zones = low(p.internal_zones)
        self.ihosts = low(p.internal_hosts)
        self.pub = low(p.public_exceptions)
        self.ext_hosts = low(p.external_hosts)
        self.org_domains = low(p.org_domains)
        self.org_stems = low(p.org_stems)
        self.own_nets, self.own_ips = self._nets(p.own_cidrs | p.own_ips)
        self.ext_nets, self.ext_ips = self._nets(p.external_ips)
        self.people = {" ".join(x.lower().split()) for x in p.fictional_people if isinstance(x, str)}
        self.people_locals = set()
        self.people_first = set()
        for name in self.people:
            parts = re.findall(r"[a-zäöüß]+", name.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue")
                               .replace("ß", "ss")) or name.split()
            raw = name.split()
            for ps in (parts, raw):
                if len(ps) >= 2:
                    fst, lst = ps[0], ps[-1]
                    self.people_first.add(fst)
                    for sep in (".", "_", "-", ""):
                        self.people_locals.add(f"{fst}{sep}{lst}")
                    self.people_locals.add(f"{fst[0]}.{lst}")
                    self.people_locals.add(f"{fst[0]}{lst}")
                    self.people_locals.add(f"{lst}.{fst}")

    @staticmethod
    def _nets(items):
        nets, ips = [], set()
        for x in items:
            try:
                if "/" in x:
                    nets.append(ipaddress.ip_network(x.strip(), strict=False))
                else:
                    ips.add(ipaddress.ip_address(x.strip()))
            except (ValueError, AttributeError):
                continue
        return nets, ips

    def in_zone(self, h: str) -> bool:
        labels = h.split(".")
        return any(".".join(labels[i:]) in self.zones for i in range(len(labels)))

    def ext_host(self, h: str) -> bool:
        if h in self.ext_hosts:
            return True
        labels = h.split(".")
        return any(".".join(labels[i:]) in self.ext_hosts for i in range(1, len(labels) - 1))

    def own(self, ip) -> bool:
        if isinstance(ip, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return any(ip.version == n.version and ip.subnet_of(n) for n in self.own_nets) or (
                ip.num_addresses == 1 and ip.network_address in self.own_ips)
        return ip in self.own_ips or any(ip.version == n.version and ip in n for n in self.own_nets)

    def external(self, ip) -> bool:
        if isinstance(ip, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return any(ip.version == n.version and ip.subnet_of(n) for n in self.ext_nets)
        return ip in self.ext_ips or any(ip.version == n.version and ip in n for n in self.ext_nets)

    def is_org(self, reg: str) -> bool:
        if reg in self.org_domains:
            return True
        try:
            from .profile import org_stem
            return org_stem(reg) in self.org_stems
        except Exception:  # noqa: BLE001
            return False


# ----------------------------------------------------------------------------------------------------------
# result helpers
# ----------------------------------------------------------------------------------------------------------

def _final(c: Candidate, verdict: str, rule: str, source: str = "rule") -> None:
    c.evidence.append(((("safe:" if verdict == "SAFE" else "secret:") + rule), 0))
    c.features["rule"] = rule
    c.verdict = verdict
    c.tier = "S" if verdict == "SECRET" else "N"
    c.verdict_source = source


_CAL_SOFT_NEG = frozenset(("dictionary_phrase", "frequent_value", "contains_cred_word"))
_CAL_PLAIN_RANDOM = frozenset(("random", "neutral_random"))
_PASSWORD_WORDS = frozenset(("password", "passwd", "passwort", "pwd", "pw", "pass", "passcode", "kennwort"))


def _calibration(c: Candidate, names: set) -> tuple[str, str]:
    """-> (class, 'S' | 'N') for grey-zone classes that the labels of the tuning folds settle almost unanimously,
    or ('', ''). Hand-set from class statistics (spec 8.5): every class listed here was >= 85 % secret or <= 3 %
    secret with at least 40 members, and Mellum2 adds nothing or errs on it (random values behind harmless names)."""
    f = c.features
    v = c.value
    n = len(v)
    prose = c.syntax_role in ("comment", "prose")
    alpha = f.get("alpha")
    # ---- secret
    if "hint_ident" in names:
        return "hint_ident_value", "S"
    if "uuid_token" in names:
        return "uuid_under_credential", "S"
    if "positional_password" in names and "positional_passphrase" in names:
        return "positional_passphrase", "S"
    if "positional_password" in names and "pw_form" in names and _positional_value_ok(v) \
            and not names & _NEG_EVIDENCE:       # as for credential_password_form: an example call, a UI string
        return "positional_password_form", "S"
    if "g3_assignment" in names and _CAL_PLAIN_RANDOM <= names:
        return "assigned_random", "S"
    if "cred_ident" in names and "pw_form" in names and not prose and not names & _CAL_SOFT_NEG \
            and "split_cred" not in names and _whole_password_literal(c, names):
        return "credential_password_form", "S"
    if alpha == "hex" and n >= 32 and f.get("random") and f.get("sem") == "neutral" and c.identifier \
            and "random" in names and names <= _CAL_PLAIN_RANDOM and c.kind in ("credential", "generic"):
        # "<name> = <long random hex>", the name saying nothing (not hash, digest, id, public ...).
        fmt = f.get("fmt")
        if c.syntax_role == "prose" and fmt == "text" and "G1" in c.generators:
            # an assignment line of a plain text file: key material behind a renamed field. A model reads the
            # hex shape as a checksum, and one such verdict stands for a whole cluster of values, so the rules
            # settle it. (JSON was tried too: notebook widget ids have the same shape there.)
            return "hex_key_under_neutral_name", "S"
    if "random" in names and names <= _CAL_PLAIN_RANDOM and not prose:
        if alpha == "alnum" and any(ch.isdigit() for ch in v) and 20 <= n <= 32 and f.get("sem") in ("neutral", "none"):
            return "alnum_key_shape", "S"         # mixed letters and digits, no separators: generated keys and tokens
        if (alpha in ("base64", "base64url") and not (v.endswith("=") and n >= 16)) or (alpha == "hex" and n <= 32):
            # digests, ids, encoded blobs behind names that say nothing; padded base64 of key size is encoded
            # key material as often as not (mixed across the folds): Mellum decides
            return "opaque_blob_without_signal", "N"
    if "pair_second" in names and "prose_signal" in names and c.syntax_role == "prose":
        return "second_of_pair_after_signal", "S"     # "login is <user> / <this>": the password slot of a pair
    if "cred_ident" in names and alpha == "digits" and 6 <= n <= 8 and not F.low_complexity(v) \
            and set(F.split_words(c.identifier or "")) & _PASSWORD_WORDS:
        # password: 482913 - a numeric password or PIN. Numbers under the other credential names are codes:
        # one-time tokens, error and status constants (10-digit 32-bit values), flags and sizes (4096)
        return "numeric_password", "S"
    # ---- not secret
    # Weight-aware classes: Mellum2 was right on about 4 of 5 grey values of a labelled sample, so a class that
    # is almost never a secret on the tuning folds AND on the holdout loses less when the rules keep it than
    # when the model masks a fifth of it (and it saves the request).
    if names == {"cred_ident", "dictionary_phrase"} and not prose:
        return "dictionary_phrase_under_credential", "N"   # plain words under a credential name: defaults, labels
    if names == {"frequent_value", "neutral_random", "random"} and not prose:
        return "frequent_random_value", "N"                 # the same opaque value all over the repo: an id
    if names == {"prose_signal"} and prose:
        return "signal_without_value_shape", "N"            # a credential word nearby, a value with no shape of one
    if names <= _CAL_PLAIN_RANDOM and c.syntax_role == "prose" and f.get("fmt") in ("log", "markdown", "xml"):
        return "random_word_in_prose", "N"     # ids and digests in docs and logs; comments and plain-text files
                                               # had too few or too mixed members on the tuning folds: Mellum decides
    if "cred_ident" in names and "pw_form" not in names:
        if f.get("shape") == "number" or alpha == "digits":
            return "number_under_credential", "N"
        if alpha == "unicode":
            return "text_under_credential", "N"
    if "cred_ident" in names and ("frequent_value" in names or "contains_cred_word" in names):
        return "name_or_common_value_under_credential", "N"
    if "decoded_random" in names and "frequent_value" in names:
        return "frequent_encoded_value", "N"
    if "pw_form_strong" in names and names <= {"pw_form_strong", "g5_short"}:
        return "symbol_mix_without_signal", "N"
    if {"dictionary_phrase", "prose_signal"} <= names and (c.syntax_role == "comment" or "pw_form" not in names) and prose \
            and "pair_second" not in names:
        return "phrase_after_signal", "N"
    if "public_ip_unknown" in names or "org_unknown_host" in names or "office_address" in names:
        return "no_ownership_signal", "N"
    if "unknown_infra_host" in names and c.syntax_role == "comment":
        return "host_mentioned_in_comment", "N"
    if "unknown_infra_host" in names:
        # an infrastructure-labelled host of an unknown zone: in deployment, HTTP and log files and in
        # non-test source it is the project's own host far more often than not (A-C and D agree), and a
        # missed one weighs double. Test code, XML, shell and data files stay grey.
        fmt, frole = c.features.get("fmt"), c.features.get("role")
        if fmt in ("conf", "http", "log", "yaml") or (fmt == "code" and frole == "source"):
            return "infra_host_in_deployment_file", "S"
    if "phone_unknown" in names:
        return "phone_without_person", "N"      # no person on the line: 0 labelled secrets in 239 (A-C + D)
    return "", ""


_NEG_EVIDENCE = frozenset(("message_text", "ui_text_key", "identifier_value", "name_value", "named_like_secret",
                           "example_context", "value_is_identifier", "value_is_envname", "g5_short", "short_plain",
                           "prose_word", "prose_phrase", "sentence_form", "metadata_ident", "hash_context",
                           "crypto_public_field", "bulk_file", "positional_user", "positional_after"))
RE_HASH_ALGO = re.compile(r"(?i)sha-?(?:1|224|256|384|512)|md[45]|pbkdf2|bcrypt|scrypt|argon2|crypt\b|hmac")


def _positional_value_ok(v: str) -> bool:
    """not a name with a counter (addon1, service-22), a host:port, a hash algorithm or a well-known default"""
    if re.fullmatch(r"[A-Za-z]+[-_]?\d{1,4}", v) and F.wordlike_share(re.sub(r"[-_]?\d+$", "", v)) >= 0.6:
        return False
    if re.search(r":\d{2,5}\Z", v) or RE_HASH_ALGO.search(v) or v.lower() in F.wordlist("common_credentials"):
        return False
    return True


def _whole_password_literal(c: Candidate, names: set) -> bool:
    """credential_password_form only for a whole literal assigned to the credential name: not a piece cut out of a
    longer string (region names, words of a message), not code (gin.H{), not a hash algorithm's name and without
    any evidence that speaks against a password."""
    v = c.value
    if not c.generators & {"G1", "G3", "G4", "G9"} or names & _NEG_EVIDENCE:
        return False
    if any(ch in v for ch in "{}[]()<>") or F.code_syntax(v) or RE_HASH_ALGO.search(v):
        return False
    if RE_TEST_TOKEN.search(v) or RE_SEQ_DIGITS.search(v) or RE_SEQ_LETTERS.search(v.lower()) or re.search(
            r"(?i)pass|secret|token", v):
        return False                      # name plus counter (tok-0001, phrase1): fixtures, not passwords
    return True


def _route(c: Candidate) -> None:
    pts = sum(p for _, p in c.evidence)
    if N_MAX < pts < S_MIN and not any(r.startswith("cal:") for r, _ in c.evidence):
        rule, to = _calibration(c, {r for r, _ in c.evidence})
        if to:
            c.evidence.append(("cal:" + rule, (S_MIN if to == "S" else N_MAX) - pts))
            pts = S_MIN if to == "S" else N_MAX
    c.features["points"] = pts
    if pts >= S_MIN:
        c.tier, c.verdict, c.verdict_source = "S", "SECRET", "rule"
    elif pts <= N_MAX:
        c.tier, c.verdict, c.verdict_source = "N", "SAFE", "rule"
    else:
        c.tier, c.verdict, c.verdict_source = "H", "UNDECIDED", ""


def _grey(c: Candidate, rule: str, pts: int = 3) -> None:
    c.evidence.append((rule, pts))
    c.features["rule"] = rule
    _route(c)


def _ctx(c: Candidate) -> str:
    f = c.features
    s = f"{f.get('left', '')} {f.get('right', '')} {c.identifier} {c.key_path}"
    return re.sub(r"[_\-]", " ", s)


def _quoted(f: dict) -> bool:
    lt, rt = f.get("left", ""), f.get("right", "")
    return bool(lt) and bool(rt) and lt[-1] in "`'\"" and rt[0] == lt[-1]


RE_SQL_IDENTIFIED_BY = re.compile(r"(?i)\bidentified[ \t]+by[ \t]*$")


def _text_credential_slot(c: Candidate, f: dict) -> bool:
    """A value bound to a credential name inside a comment or a line of prose ("# password: kvqzt",
    "DB_PASS=Wqzvbk4" in a README, "... identified by Xqvplm"), that ends the line (or the SQL clause) and is no
    dictionary word: the credential of a commented-out or documented setting, not a word of a sentence. A
    sentence goes on after its word ("password: must be ..."); a word, a name with a dot or non-ASCII text is
    a description or a reference and keeps the prose-word penalty. So does a value the repo mentions on more
    than one line (an instance name under ORACLE_SID reappears in "--name ..." and connection strings); without
    repo statistics (a probe of a k=v piece) that is unknown, and the penalty stays."""
    v = c.value
    if not c.identifier or len(v) < 4 or not v.isascii() or "." in v or f.get("value_places", 2) > 1:
        return False
    if F._is_word(v.lower()) or F.compound_cover(v) >= 0.5:
        return False
    return not f.get("right", "").strip(" \t\r\"'`;,\\") or bool(RE_SQL_IDENTIFIED_BY.search(f.get("left", "")))


# ----------------------------------------------------------------------------------------------------------
# hard SAFE rules (spec 8.3)
# ----------------------------------------------------------------------------------------------------------

def _is_placeholder(v: str, f: dict) -> bool:
    s = v.strip()
    low = s.lower()
    if not s:
        return True
    if low in F.wordlist("placeholder_words") or low in AUTH_SCHEMES:
        return True
    if F.RE_PLACEHOLDER_FULL.match(s):
        return True
    if low.startswith(("your", "my-", "my_", "insert", "enter-", "enter_", "replace", "put-", "put_",
                       "add-your", "add_your", "<", "xxx", "todo", "fixme", "changeme", "change_me")):
        if not f.get("random") or low.startswith(("your", "<", "xxx")):
            return True
    m = F.RE_PLACEHOLDER.search(s)
    if m:
        rest = (s[:m.start()] + s[m.end():]).strip(" :@/=-_.")
        if len(rest) < 8 or not F.is_random(rest):
            return True
    if re.fullmatch(r"[*•xX#?.\-_]+", s):
        return True
    if RE_TYPE_NAME.fullmatch(s):
        return True                       # password: ?string, token: str, secret: String
    return False


def _is_example(v: str, f: dict) -> bool:
    low = v.lower()
    if low in F.example_values():
        return True
    if any(w in low for w in ("example", "dummy", "sample", "placeholder", "redacted", "fake", "xxxxxxxx",
                              "changeme", "replace_me", "replaceme", "notarealkey", "not_a_real", "insecure")):
        return True
    if F.RE_JWT.match(v):
        payload = _b64json(v.split(".")[1])
        if isinstance(payload, dict) and str(payload.get("sub")) == "1234567890" and \
                str(payload.get("name", "")).lower() in ("john doe", "jane doe"):
            return True
    dec = f.get("decoded") or ""
    if "1234567890" in dec and ("John Doe" in dec or "Jane Doe" in dec):
        return True                       # a piece of the well-known documentation JWT
    m = F.RE_USERPASS.match(dec.strip()) if dec else None
    if m and m.group(2).lower() in F.wordlist("placeholder_words") and (
            m.group(1).lower() in F.wordlist("placeholder_words") or m.group(1).lower() in ("user", "username")):
        return True                       # Basic auth of foo:bar, user:password and the like
    return False


def _b64json(seg: str):
    try:
        raw = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        return json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _pem_header(c: Candidate, fi: FileInfo | None, window: int = 200_000) -> str:
    if fi is None:
        return ""
    i = fi.text.rfind("-----BEGIN", max(0, c.start - window), c.start + 1)
    if i < 0:
        return ""
    if fi.text.find("-----END", i, c.start) >= 0:
        return ""                          # the block closed before this candidate
    j = fi.text.find("-----", i + 10, i + 200)
    return fi.text[i:j].upper() if j > 0 else fi.text[i:i + 60].upper()


def _pem_body_line(c: Candidate, f: dict, fi: FileInfo | None) -> str:
    """Header of the open PEM block when this candidate is a whole base64 body line, else ''."""
    if fi is None or len(c.value) < 16 or f.get("alpha") not in ("base64", "base64url", "alnum", "hex"):
        return ""
    stripped = (c.line_text or "").strip().strip("\"',;+\\n").strip()
    if len(c.value) < 0.8 * max(1, len(stripped)):
        return ""
    return _pem_header(c, fi, 20_000)


def _hash_shaped(v: str, f: dict) -> str:
    """'' | 'prefixed' | 'hex' | 'short' | 'b64'"""
    if F.RE_HASH_PREFIX.match(v) or v.startswith(("SHA256:", "SHA1:", "MD5:", "sha256:", "sha512:")):
        return "prefixed"
    alpha = f.get("alpha")
    n = len(v)
    if alpha == "hex" and n in (32, 40, 56, 64, 96, 128):
        return "hex"
    if alpha in ("hex", "digits") and 7 <= n <= 12:
        return "short"
    if alpha in ("base64", "base64url") and n in (24, 28, 43, 44, 64, 86, 88) and v.endswith("="):
        return "b64"
    return ""


DIGEST_BYTES = frozenset((16, 20, 28, 32, 48, 64))     # md5, sha1, sha224, sha256, sha384, sha512
RE_HASH_ALGO_NAME = re.compile(r"(?i)(?:sha-?(?:1|224|256|384|512)|md[45]|sha3\w*|blake\w*|crc\w*|xxh\w*)\Z")
RE_B64_MARKED = re.compile(r"(?=.*(?:[+/]|=\Z))[A-Za-z0-9+/_-]+={0,3}\Z")   # "+", "/" or padding: not a nanoid


def _not_a_digest(c: Candidate, f: dict) -> bool:
    """A whole base64-looking value under a hash-like name (layout_hash, build_id, asset_rev) that is not the
    base64 of any digest: a digest written in base64 is the canonical encoding of exactly 16, 20, 28, 32, 48 or
    64 bytes (an encoder leaves the bits under the '=' padding zero). Anything else cannot be the hash the name
    claims; it is a random value kept under a harmless name. Hex values, values with an algorithm prefix and
    pieces cut out of a longer literal (SHA256:<b64>/<b64>) are left to the hash rules."""
    v = c.value
    if c.syntax_role not in ("string_literal", "config_value") or not c.identifier or not f.get("random"):
        return False
    if not set(f.get("ident_words") or ()) & F.HASH_WORDS or RE_HASH_ALGO_NAME.match(c.identifier):
        return False
    if f.get("alpha") not in ("base64", "base64url") or not RE_B64_MARKED.match(v) or _hash_shaped(v, f) == "prefixed":
        return False
    if not (any(ch.islower() for ch in v) and any(ch.isupper() for ch in v)):
        return False
    r = f.get("right", "")[:1]
    if r and (r.isalnum() or r in "+/=_-"):
        return False                      # a piece of a longer token
    core = v.replace("-", "+").replace("_", "/").rstrip("=")
    try:
        raw = base64.b64decode(core + "=" * (-len(core) % 4), validate=True)
    except (binascii.Error, ValueError):
        return True
    return len(raw) not in DIGEST_BYTES or base64.b64encode(raw).decode().rstrip("=") != core


def _mixed_case_hex(c: Candidate, f: dict) -> bool:
    """Hex with upper- and lower-case letters mixed at random: no hash tool, hex encoder or id generator writes
    hex that way (each writes one case), so it is no digest, object id or constant but a value whose case was
    scrambled. Checksummed addresses (0x..., EIP-55) and fields of crypto test vectors are left out."""
    v = c.value
    if len(v) < 16 or f.get("alpha") != "hex" or not f.get("random") or f.get("sem") == "crypto_public":
        return False
    if f.get("left", "").endswith(("0x", "0X")):
        return False
    return sum(ch in "ABCDEF" for ch in v) >= 3 and sum(ch in "abcdef" for ch in v) >= 3


RE_HASH_WORD_TEXT = re.compile(r"(?i)\b(?:commit|sha\w*|md5|digest|checksum|integrity|hash\w*|build|revision|rev"
                               r"|release|etag|fingerprint|crc\w*|oid)\b")


def _signal_after_hash_word(c: Candidate, f: dict) -> bool:
    """'# TODO remove before release, staging login is <hex>': in a comment, a credential word that comes after the
    last hash word names what the value is; the hash word belongs to another clause."""
    if c.syntax_role != "comment":
        return False
    left = f.get("left", "")[-80:]
    h = max([m.end() for m in RE_HASH_WORD_TEXT.finditer(left)] + [-1])
    p = max([m.end() for m in RE_PROSE_SIG.finditer(left)] + [-2])
    return p > h


def _hash_context(c: Candidate, f: dict) -> bool:
    if f.get("sem") == "hash":
        return True
    if _signal_after_hash_word(c, f) and not _hash_shaped(c.value, f) == "prefixed":
        return False
    left = f.get("left", "").lower()[-60:]
    right = f.get("right", "").lower()[:30]
    words = set(re.findall(r"[a-z0-9]+", left + " " + right))
    words |= set(f.get("ident_words") or ())
    return bool(words & F.HASH_WORDS) or "@sha256" in left or bool(
        RE_HASH_NAME.search("".join(f.get("ident_words") or ())))


RE_URL_USERINFO_LEFT = re.compile(r"[A-Za-z][\w+.-]*://[^\s/@:\"'`]*:\s*$")


# A private key in any usual encoding has at least 32 characters (128 bit as hex; 256 bit as base64 has 43). A
# shorter value in a field named like an asymmetric key is the NAME of a key: an alias, a test-vector label
# ("PrivateKey=<curve>-1" followed by the PEM block, "PeerKey=<name>-pub"), a key-store entry. On all four folds
# no such value was labelled (0 of about 1 600, more than 1 100 of them decoys). A key-pair field names two keys
# ("<private name>:<public name>"); each part is judged like a single name.
ASYM_KEY_MIN = F.ASYM_KEY_MIN
RE_ASYM_KEY_IDENT = F.RE_ASYM_KEY_IDENT
RE_ASYM_KEY_OTHER = re.compile(r"(?i)pass|pwd|phrase|secret|token|pin")
RE_KEY_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[-_.:][A-Za-z0-9]+){1,6}\Z")
RE_LETTER_RUN = re.compile(r"[A-Za-z]+")


def _label_form(v: str) -> bool:
    """name-like text in parts: every run of letters in one case (or capitalised), as in <owner>_<curve>_<role>."""
    if not RE_KEY_LABEL.match(v):
        return False
    return all(r.islower() or r.isupper() or (r[0].isupper() and r[1:].islower()) for r in RE_LETTER_RUN.findall(v))


def _key_reference(ident: str, v: str, f: dict) -> bool:
    if not RE_ASYM_KEY_IDENT.search(ident) or RE_ASYM_KEY_OTHER.search(ident) or F.RE_TOKEN.match(v):
        return False
    if len(v) < ASYM_KEY_MIN:
        return not f.get("random") or _label_form(v)
    a, sep, b = v.partition(":")           # a pair of names
    return bool(sep) and "pair" in ident.lower() and all(
        0 < len(x) < ASYM_KEY_MIN and _label_form(x + "-0") for x in (a, b))


# The name of an algorithm, key type or curve with its sizes and mode, and nothing else: it says what kind of
# key is meant. 0 labelled of about 5 800 such values on all four folds, 180 of them decoys the rules masked or
# asked about because they stand under "key" or "cipher".
RE_ALGORITHM_VALUE = re.compile(
    r"(?i)(?:rsa|dsa|ecdsa|eddsa|ed25519|ed448|x25519|x448|ecdh|aes|3des|sm[234]|sha|md5|hmac|cmac|chacha20"
    r"|poly1305|blowfish|camellia|rc4|secp|brainpool)[-_]?\d{0,5}[a-z]?\d?"
    r"(?:[-_](?:\d{1,5}|cbc|gcm|ecb|ctr|cfb|ofb|ccm|xts|sha\d*|pss|oaep|pkcs\d*|[a-z]\d{1,4}))*\Z")
RE_HEX_WORD_TABLE = re.compile(r"0x[0-9a-fA-F]{8,16}(?:\s*,\s*0x[0-9a-fA-F]{8,16})+,?\Z")
# "<label:> mnemonic<TAB>operands" or a dot directive: one statement of assembler source (perlasm heredocs,
# inline assembly in literals). 0 labelled of about 15 600 candidates on such lines on all four folds.
RE_ASM_STATEMENT = re.compile(
    r"\s*(?:[.\w$]+:\s*)?(?:\.(?:long|quad|byte|word|size|type|globl|global|align|rva|section|ascii|asciz)\s+\S"
    r"|[a-z][a-z0-9]{1,15}\t+[^\t]*(?:%[a-z]{2,5}\d*\b|\$[A-Za-z_0-9]|\.L\w|\b0x[0-9a-fA-F]))")


def _hard_safe(c: Candidate, f: dict, fi: FileInfo | None) -> str:
    v = c.value
    n = len(v)
    sem = f.get("sem")
    shape = f.get("shape")
    if n > F.MAX_ANALYSE and c.kind != "private_key" and "G12" not in c.generators:
        return "too_long"
    if c.kind == "credential" and c.generators <= {"G3"} and RE_URL_USERINFO_LEFT.search(f.get("left", "")[-80:]) \
            and "@" in v:
        return "url_userinfo"             # scheme://user:pw@host/path read as "user: value": the URL rules judge it
    if _is_placeholder(v, f):
        return "placeholder"
    if RE_PLACEHOLDER_DEFAULT.search(f.get("left", "")[-60:]) and not F.RE_TOKEN.match(v) and not f.get("random"):
        # ${DB_PASSWORD:fallback}: the default of a placeholder expression is a development default, unless it
        # is a random string (then it is the real value written as a fallback). The verdict comes from the
        # place, not from the value, so it has its own name and does not overrule the same value elsewhere.
        return "placeholder_default"
    if _is_example(v, f):
        return "example"
    if (F.RE_TOKEN.match(v) or F.RE_JWT.match(v)) and not _token_body_real(v):
        return "example"                  # k3.local.QQQQ...Q, an alg "none" JWT: a test vector, not an issued token
    if v.lower() in F.wordlist("common_credentials") and c.kind not in ("private_key", "token"):
        return "common_value"             # admin, changeme, password123: well-known defaults (spec 8.9's list)
    if c.kind == "url_cred" and "://" not in v and not _url_password_plausible(
            v, (re.search(r"([^\s/:@\"'`]+):\Z", f.get("left", "")) or [None, None])[1]):
        return "common_value"             # the url_password rule's own test failed: %s, $VAR, user=password, pwd1
    if c.syntax_role in ("prose", "comment") and RE_ID_LEFT.search(f.get("left", "")[-30:]) and \
            f.get("sem") not in ("cred_strong", "cred_weak") and not F.RE_TOKEN.match(v):
        return "structure"                # request id=..., trace_id: ... in logs and docs
    if RE_TRUNCATED.search(v[-8:]) and c.kind != "private_key":
        return "placeholder"              # eyJhbGciOi...: a shortened value in docs, unusable as a credential
    if RE_ARN.match(v):
        return "reference"                # arn:aws:kms:region:account:key/...: a resource name, not key material
    structural = bool(F.RE_TOKEN.match(v)) or c.kind in ("private_key", "url_cred") or bool(c.encoding)
    partial = "G1" not in c.generators or c.syntax_role in ("comment", "prose", "identifier")
    left0 = f.get("left", "")
    assign_ctx = c.syntax_role in ("comment", "prose") and bool(RE_PROSE_SIG.search(left0[-80:])) and bool(
        RE_PROSE_ASSIGN.search(left0[-8:])) and not F.code_syntax(v, strong=True)
    if not structural and not assign_ctx and ((partial and F.code_like(v)) or (
            F.code_syntax(v, strong=sem == "cred_strong") and not f.get("random"))):
        return "code_text"
    if c.syntax_role == "identifier" and not f.get("random") and not F.RE_TOKEN.match(v):
        return "identifier"
    if RE_DIGEST_INSIDE.search(v[:200]):
        return "hash_context"
    if F.RE_PW_HASH.match(v):
        return "password_hash"
    if F.RE_ENCRYPTED.search(v[:64]):
        return "encrypted"
    if c.kind == "private_key" or "G12" in c.generators:
        hdr = _pem_header(c, fi)
    else:
        hdr = _pem_body_line(c, f, fi)
    f["pem_header"] = hdr
    if hdr and "PRIVATE" not in hdr and ("CERTIFICATE" in hdr or "PUBLIC" in hdr or "PARAMETERS" in hdr):
        return "public_key"
    left = f.get("left", "")
    if F.RE_SSH_BLOB.match(v) or F.RE_SSH_PUBKEY.search(left[-40:]) or v.startswith(
            ("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-", "ssh-dss ")) or v in SSH_KEY_TYPES:
        return "public_key"
    if v.startswith("-----BEGIN") and "PRIVATE" not in v[:60]:
        return "public_key"
    if _no_key_material(c, v):
        return "pem_armour_only"          # "-----BEGIN RSA PRIVATE KEY-----\n" . $body: the marker holds no key
    if F.RE_PUBLIC_TOKEN.match(v) or left.endswith("pk."):
        return "public_token"
    if sem == "public" and not F.RE_TOKEN.match(v):
        return "public_token"
    if n < 2 * ASYM_KEY_MIN and _key_reference(c.identifier or "", v, f):
        return "key_reference"
    dcls = f.get("decoded_class")
    if dcls in F.HARMLESS_DECODED and not (sem == "cred_strong" and dcls in ("identifier", "sentence")):
        return "harmless_decoded"
    if (f.get("low_complexity") and n >= 4) or (f.get("decoded") and F.low_complexity(f["decoded"])):
        return "low_complexity"
    pm = re.match(r"[A-Za-z]{2,12}:(.{6,})\Z", v) or re.match(r"(?:[A-Za-z0-9-]{1,16}\.){1,3}([^.]{16,})\Z", v)
    if pm and F.low_complexity(pm.group(1)):
        return "low_complexity"             # hexsalt:000102..., hex:0b0b0b..., k3.local.AAAAAAAA...
    if f.get("alpha") == "hex" and n == 24 and sem not in ("cred_strong", "cred_weak", "cred_hint"):
        return "structure"                # 12-byte object ids
    if sem != "cred_strong" and RE_ALGORITHM_VALUE.match(v):
        return "algorithm_name"           # Key = RSA-2048, cipher: aes-256-gcm, curve = secp256k1: what KIND of key
    if RE_HEX_WORD_TABLE.match(v.strip()):
        return "structure"                # 0x428a2f98,0x71374491,...: a table of machine words, not text
    if c.kind == "generic" and RE_ASM_STATEMENT.match(c.line_text or ""):
        return "code_text"                # an operand of an assembler statement inside a literal or heredoc
    if shape in ("version", "date"):
        return "structure"
    if shape == "number" and sem not in ("cred_strong",):
        return "structure"
    if F.RE_GA_COOKIE.match(v):
        return "structure"
    if shape in ("uuid", "ulid") and sem not in ("cred_strong", "cred_weak") and not RE_PROSE_SIG.search(
            left[-40:]) and not _case_mixed_uuid(v, f):
        if sem in ("id", "metadata", "hash", "none") or RE_ID_CTX.search(left[-60:] + " " + c.identifier):
            return "structure"
    if shape in ("envname", "path", "funccall", "mime", "header", "image_ref"):
        return "reference"
    if RE_ENV_REF.search(v[:200]):
        return "reference"
    hs = _hash_shaped(v, f)
    if hs == "prefixed":
        return "hash_context"
    if (hs or (f.get("alpha") == "hex" and n >= 16)) and _hash_context(c, f) and (
            sem not in ("cred_strong",) or RE_HASH_NAME.search("".join(f.get("ident_words") or ()))
            or "sha" in (f.get("ident_words") or ())) \
            and not _not_a_digest(c, f) and not _mixed_case_hex(c, f):    # "sha" as a word of the name (password_sha), not "shared"
        return "hash_context"             # passwordMD5 = "<32 hex>": the digest of a password, not the password
    if sem == "metadata" and (f.get("base_cred") or not f.get("random")):
        return "metadata_ident"
    if sem == "username" and not f.get("random") and not F.RE_TOKEN.match(v):
        return "username"
    words = len(v.split())
    if words >= 5 and not f.get("random") and not c.encoding:
        return "code_text"
    if f.get("spaces") and F.RE_FORMAT.search(v[:400]) and not c.encoding:
        return "code_text"
    if c.kind in ("generic", "person") and RE_LICENSE.search(c.line_text[:400] if c.line_text else ""):
        if not F.RE_TOKEN.match(v) and not f.get("random"):
            return "license_author"
    if (RE_ELIDED_LEFT.match(v) or RE_ELIDED_RIGHT.match(f.get("right", ""))) and c.kind != "private_key":
        return "elided"                   # not "placeholder": a word before "..." in prose must not unmask its twin
    if RE_WINDOWS_SID.match(v) or ((c.identifier or "").lower() == "sid" and RE_POLICY_STMT_ID.match(v)):
        return "structure"
    if c.syntax_role == "identifier" and RE_BASE_TYPE_LEFT.search(f.get("left", "")):
        return "identifier"               # the base type of a declared class is a type name, however it is spelled
    if f.get("role") == "lockfile" and c.kind in ("generic", "credential") and not F.RE_TOKEN.match(v):
        # a lockfile is written by the package manager: versions, URLs and content hashes of dependencies
        # (a token in a registry URL is a url_cred or matches a token format and stays with those rules)
        return "structure"
    if f.get("fmt") == "xml" and RE_CSRF_NAME.search(c.identifier or "") and "token" in (c.identifier or "").lower():
        return "structure"                # a per-session anti-forgery nonce sent to every visitor of the page
    if f.get("fmt") == "markdown" and RE_MD_LINK_DEF.match(c.line_text or ""):
        return "reference"
    iw = f.get("ident_words") or ()
    if "sid" in iw and DB_SID_WORDS & set(iw) and RE_DB_SID_VALUE.fullmatch(v):
        return "structure"
    return ""


# ----------------------------------------------------------------------------------------------------------
# hard SECRET rules (spec 8.4)
# ----------------------------------------------------------------------------------------------------------

def _token_plausible(v: str, f: dict) -> bool:
    return len(v) >= 16 and not f.get("low_complexity") and f.get("ent_rel", 0) >= 0.55


def _jwt_valid(v: str) -> bool:
    hdr = _b64json(v.split(".")[0])
    return isinstance(hdr, dict) and ("alg" in hdr or "typ" in hdr)


def _no_key_material(c: Candidate, v: str) -> bool:
    """A BEGIN/END marker with no base64 body of key length beside it, or a key piece that is only an escape
    ("\\n" between concatenated parts), contains nothing of the key."""
    body = re.sub(r"(?:\\+[rn])+", " ", RE_PEM_ARMOUR.sub("", v))
    if "-----BEGIN" in v:
        return not RE_KEY_BODY.search(body)
    return (c.kind == "private_key" or "G12" in c.generators) and not re.search(r"[A-Za-z0-9+/]{4,}", body)


def _token_body_real(v: str) -> bool:
    """A provider-shaped token whose body is a test vector, not an issued credential: 16 equal characters in a
    row never occur in a random body (k3.local.QQQQ...: a fixed test key), and a JWT signed with alg "none"
    carries no signature, so it authorises nothing."""
    if re.search(r"(.)\1{15}", v):
        return False
    if F.RE_JWT.match(v):
        hdr = _b64json(v.split(".")[0])
        if isinstance(hdr, dict) and str(hdr.get("alg", "")).lower() == "none":
            return False
    return True


def _bearer_plausible(tok: str) -> bool:
    """The value after "Bearer" is a token only when it starts with an RFC 6750 b64token run of at least 20
    characters: issued tokens carry >= 120 bits. ${CONST}, %s, a markdown link ("Bearer Token](#...)") or
    a short fixture word (my-token, tok42) is not one. A JWT header alone ({"alg":"ES256"}) holds no claim
    and no signature."""
    m = RE_B64TOKEN.match(tok)
    if not m or len(m.group(0)) < 20:
        return False
    return not _jwt_header_only(m.group(0))


def _jwt_header_only(tok: str) -> bool:
    hdr = _b64json(tok) if tok.startswith("eyJ") and "." not in tok else None
    return isinstance(hdr, dict) and bool(hdr) and set(hdr) <= {"alg", "typ", "kid", "cty"}


def _url_password_plausible(v: str, user: str | None = None) -> bool:
    """The password slot of user:password@host holds a value, not the rest of a URL (https://host read as
    user 'https'), a format directive (%s), an escape, an environment variable's name or a well-known default."""
    s = v.strip()
    if len(s) < 3 or s.startswith(("/", "@", "\\")) or F.RE_ENVNAME.match(s) or s.lower() in F.wordlist(
            "common_credentials"):
        return False
    if user is not None and user.lower() == s.lower():
        return False                      # gorm:gorm@, guest:guest@: a default account, not a secret
    if re.fullmatch(r"`?\$\{?[A-Za-z_][\w:.]*\}?", s):
        return False                      # user:$TOKEN@, user:`$Token@ (PowerShell): a variable, not its value
    base = re.sub(r"[\d\s_.-]+\Z", "", urllib.parse.unquote(s)).lower()
    if base in F.wordlist("common_credentials"):
        return False                      # letmein123, password%201, pwd1: a well-known default with a counter
    if re.fullmatch(r"(?:%[-+ #0-9.]*[a-zA-Z]|\{\w*\}|\\[a-z])+", s):
        return False
    return True


def _scrambled_list(c: Candidate) -> bool:
    """A comma list of short groups (G7's list form, no 0x prefix, nothing decoded) that only key material
    written out in pieces looks like: f3, 9e, 2c1, b, ... or 9kq2, 7zt0, ... Names never start with a digit,
    numbers have no letters (1e3 aside) and quantities carry one unit (7d, 30d), so a list that has a
    digit-led item with letters and whose items take at least three digit/letter forms is not code, and
    neither is a list of three or more digit-letter-digit groups with assorted letters (unit and exponent
    letters left out: 1h30m, 16x16, 2e5)."""
    if "G7" not in c.generators or c.encoding or "," not in c.value:
        return False
    items = [x.strip() for x in c.value.strip().rstrip(",").split(",")]
    if len(items) < 6 or any(x[:2] in ("0x", "0X") for x in items):
        return False
    forms = {re.sub(r"[A-Za-z]+", "a", re.sub(r"[0-9]+", "9", x)) for x in items}
    # a long run of 1-3 hex digits per item in all forms (fd, 759, c2, 3e) is a byte dump with the 0x dropped
    hex_dump = len(items) >= 8 and all(re.fullmatch(r"[0-9a-f]{1,3}|[0-9A-F]{1,3}", x) for x in items)
    if len(forms) >= 3 and (hex_dump or any(x[:1].isdigit() and not x.isdigit() for x in items)):
        return True
    groups = [x for x in items if RE_LIST_SANDWICH.match(x)]
    letters = {ch for x in groups for ch in x.lower() if ch.isalpha()} - set("exhmsdw")
    return len(groups) >= 3 and len(letters) >= 3


def _case_mixed_uuid(v: str, f: dict) -> bool:
    """UUID-shaped, but one group mixes upper and lower case (Ab3dE9f0-...). UUID formatters print all lower or
    all upper case; a registry id written by hand keeps one case per group at least. Case flipped inside a
    group is a random token dressed as a UUID."""
    return f.get("shape") == "uuid" and any(
        any(ch.islower() for ch in g) and any(ch.isupper() for ch in g) for g in v.split("-"))


def _hard_secret(c: Candidate, f: dict, fi: FileInfo | None) -> str:
    v = c.value
    if _scrambled_list(c):
        return "scrambled_list"
    if _case_mixed_uuid(v, f):
        return "scrambled_uuid"
    if _no_key_material(c, v):
        pass                              # the armour line alone: no key material to protect
    elif c.kind == "private_key" or "G12" in c.generators:
        hdr = _pem_header(c, fi)
        if not hdr or "PRIVATE" in hdr or "ENCRYPTED" in hdr or "PGP" in hdr:
            return "private_key"
    elif f.get("pem_header") and "PRIVATE" in f["pem_header"]:
        return "private_key"
    if F.RE_TOKEN.match(v) and _token_body_real(v):
        if not F.RE_JWT.match(v) or _jwt_valid(v):
            return "token_format"
    if ("G2" in c.generators or c.kind == "token") and _token_plausible(v, f) and (
            f.get("random") or F.RE_TOKEN_PREFIX.match(v)) and not F.code_like(v) and _token_body_real(v):
        if not F.RE_JWT.match(v) or _jwt_valid(v):
            return "token_format"
    um = re.search(r"([^\s/:@\"'`]+):\Z", f.get("left", ""))
    if c.kind == "url_cred" and "://" not in v and _url_password_plausible(v, um.group(1) if um else None):
        return "url_password"
    left = f.get("left", "").lower()
    dc = f.get("decoded_class")
    if re.search(r"\bbasic\s*[`'\"]?$", left[-20:]):
        if dc == "userpass" or (f.get("alpha") in ("base64", "base64url", "alnum") and len(v) >= 8
                                and dc not in F.HARMLESS_DECODED and (f.get("random") or v.endswith("="))):
            return "basic_auth"
    if re.search(r"\bbearer\s*[`'\"]?$", left[-20:]) and _bearer_plausible(v) and (
            f.get("random") or f.get("ent_rel", 0) >= 0.6):
        return "bearer"
    # HTTP "NTLM <token>" / "Negotiate <token>": an NTLM or SPNEGO/Kerberos exchange message; the
    # authenticate message carries the password-derived response, a Kerberos ticket can be replayed
    if (re.search(r"\b(?:ntlm|negotiate)\s*[`'\"]?$", left[-24:]) and len(v) >= 20 and f.get("random")
            and f.get("alpha") in ("base64", "base64url", "alnum")) or RE_NTLM_AUTH_MSG.match(v):
        return "auth_exchange"
    dec = f.get("decoded") or ""
    if dec and (F.RE_TOKEN.match(dec.strip()) or (F.RE_TOKEN_PREFIX.match(dec.strip()) and len(dec) >= 16)):
        return "decoded_token"
    sem = f.get("sem")
    if sem in ("cred_strong", "cred_weak") and f.get("random") and f.get("dict_share", 0) < 0.25 \
            and (c.syntax_role not in ("comment", "prose") or c.identifier) and not RE_SEQ_PLACEHOLDER.search(v.lower()):
        return "cred_random"
    return ""


# ----------------------------------------------------------------------------------------------------------
# positional arguments and prose pairs
# ----------------------------------------------------------------------------------------------------------

def _split_args(s: str, start: int) -> list[tuple[int, int]]:
    """Top-level argument spans of a call whose '(' is at start-1. Stops at the matching ')'."""
    args, depth, i, a0, q = [], 0, start, start, ""
    n = len(s)
    while i < n:
        ch = s[i]
        if q:
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                q = ""
        elif ch in "\"'`":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                args.append((a0, i))
                return args
            depth -= 1
        elif ch == "," and depth == 0:
            args.append((a0, i))
            a0 = i + 1
        i += 1
    args.append((a0, n))
    return args


def _userish(s: str) -> bool:
    return bool(RE_USERISH.fullmatch(s)) and len(s) <= 32


def _pwish(s: str) -> bool:
    """Could be a password in a password position: not code, not a camelCase identifier."""
    if len(s) < 4 or any(ch.isspace() for ch in s) or F.code_like(s):
        return False
    return not RE_CAMEL.fullmatch(s)


def _pwish_strict(s: str) -> bool:
    return F.pw_shape(s) or F.is_random(s)


def _hostish(s: str) -> bool:
    return s == "localhost" or F.shape_of(s) in ("host", "ip", "url")


def positional_role(c: Candidate) -> str:
    """'password' | 'user' | 'after' | '' for a string literal passed positionally to a connect-like call."""
    lt = c.line_text or ""
    if len(lt) > 4000 or "(" not in lt:
        return ""
    col = (c.col or 1) - 1
    if lt[col:col + len(c.value)] != c.value:
        col = lt.find(c.value)
        if col < 0:
            return ""
    qpos = col - 1 if col > 0 and lt[col - 1] in "\"'`" else col
    stack, q, i = [], "", 0
    while i < qpos:
        ch = lt[i]
        if q:
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                q = ""
        elif ch in "\"'`":
            q = ch
        elif ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            stack.pop()
        i += 1
    if q or not stack:
        return ""
    p = stack[-1]
    m = re.search(r"([A-Za-z_$][\w$.:]*)\s*$", lt[:p])
    if not m:
        return ""
    connect_like = bool(RE_CONNECT.search(m.group(1)))
    strs, mine, port_after = [], -1, set()
    for a0, a1 in _split_args(lt, p + 1):
        text = lt[a0:a1].strip()
        if re.match(r"[A-Za-z_]\w*\s*[=:](?!=)", text):
            if a0 <= qpos < a1:
                return ""              # keyword argument: the identifier rules decide
            continue
        if len(text) >= 2 and text[0] in "\"'`" and text[-1] == text[0]:
            if a0 <= qpos < a1:
                mine = len(strs)
            strs.append(text[1:-1])
        elif text.isdigit() and strs:
            port_after.add(len(strs) - 1)          # numeric argument right after a string: host, port
    if mine < 0 or len(strs) < 2:
        return ""
    # (host, [port], user, password, ...) or (user, password, ...)
    first_host = _hostish(strs[0]) or (0 in port_after and not _pwish_strict(strs[0]))
    if not connect_like and not (first_host and "G9" in c.generators):
        return ""
    user_idx = 1 if first_host else 0
    pw_idx = user_idx + 1
    if pw_idx >= len(strs) or _hostish(strs[pw_idx]) or not _pwish(strs[pw_idx]) or not _userish(strs[user_idx]):
        pw_idx = -1
    if mine == pw_idx:
        return "password"
    if pw_idx >= 0 and mine > pw_idx:
        return "after"
    if mine == user_idx and _userish(strs[mine]) and mine < len(strs) - 1:
        return "user"
    return ""


def _pair_role(c: Candidate, f: dict) -> str:
    left, right = f.get("left", ""), f.get("right", "")
    if RE_PAIR_SECOND.search(left[-12:]):
        return "second"
    lw = left[-80:]
    m = RE_PAIR_WITH.search(lw)
    if m and (_userish(m.group(1)) or "@" in m.group(1)) and RE_PROSE_SIG.search(lw[:m.start()]):
        # "log in as `ops` with `<this>`": a quoted user name after a login word, then the quoted value
        return "second"
    if RE_PAIR_FIRST.match(right[:12]) and not right[:3].strip().startswith("//"):
        return "first"
    return ""


# ----------------------------------------------------------------------------------------------------------
# evidence points (spec 8.5)
# ----------------------------------------------------------------------------------------------------------

RE_PASSPHRASE = re.compile(r"[^\W\d_]{2,}(?:[._-][^\W\d_]{2,}){2,5}\d{0,4}")


def _passphrase(v: str) -> bool:
    """three to six words joined by '.', '_' or '-' (an optional number at the end), none of them a credential word:
    the shape of generated passphrases, not of dotted config keys (those name the credential they configure)."""
    return bool(RE_PASSPHRASE.fullmatch(v)) and not re.search(
        r"(?i)pass|secret|token|key|auth|login|user|name|label|title|error|button|field|placeholder", v)


def _hint_value(c: Candidate, f: dict) -> bool:
    """A whole value assigned to a name that hints at a secret without naming it (unlock_code, magic_word,
    sesame, *_phrase): one token that is no word, no number and no code. Such names exist to hold the very
    thing they unlock; texts and labels under them have spaces or read as words."""
    v = c.value
    if len(v) < 6 or f.get("spaces") or f.get("dict_share", 0) >= 0.5 or not any(ch.isalpha() for ch in v):
        return False
    if F.code_syntax(v, strong=True) or "://" in v or f.get("low_complexity") or f.get("shape") not in (
            "other", "ulid", "uuid") or RE_SEQ_LETTERS.search(v.lower()) or re.fullmatch(r"\\[a-z0-9]{1,5}", v):
        return False
    if c.generators & {"G1", "G3", "G4", "G8", "G9"}:
        return c.syntax_role not in ("comment", "prose") or bool(c.identifier)
    return False


RE_HIDDEN_WORD = re.compile(r"[A-Za-z0-9_]{6,40}")


RE_DECODE_CALL = re.compile(r"(?i)chr\(|fromcharcode|bytes\(|bytearray|decode|\.join|char|\(byte\)|byte\[\]|\[\]byte|string")


def _hidden_word(c: Candidate, f: dict, dec: str, dec_cls: str) -> bool:
    """A short run of letters and digits that was written encoded on purpose: nobody spells a readable word as
    decimal character codes or base64-encodes a handful of random letters unless the point is to hide it
    (bytes([113, 119, ...]).decode(), "cXdrenB4dm1s"). Byte tables are written in hex and leave the
    letter range; encoded words, ids and labels decode to dictionary text and stay plain."""
    if not dec or dec_cls in F.HARMLESS_DECODED or not RE_HIDDEN_WORD.fullmatch(dec) \
            or not any(ch.isalpha() for ch in dec):
        return False
    low = dec.lower()
    if F.low_complexity(dec) or RE_SEQ_LETTERS.search(low) or RE_SEQ_DIGITS.search(low):
        return False
    enc = c.encoding or f.get("decoded_enc")
    if enc == "charcodes":
        # a plain list of numbers between 48 and 122 "decodes" to letters too (scores, temperatures, ids): it
        # is a hidden word only where the code turns it into text or the name says credential (all 79 labelled
        # lists on the four folds have one of the two)
        return "x" not in c.value.lower() and (f.get("sem") in ("cred_strong", "cred_weak", "cred_hint")
                                               or bool(RE_DECODE_CALL.search(c.line_text or "")))
    if enc in ("b64", "b64url") and "G1" in c.generators:
        return dec_cls == "plain" and (F.letter_noise(dec) or F.gibberish(dec))
    return False


def _evidence(c: Candidate, f: dict) -> None:
    v = c.value
    n = len(v)
    sem = f.get("sem")
    ev = c.evidence
    rnd = f.get("random")
    prose = c.syntax_role in ("comment", "prose")
    cred_ident = sem in ("cred_strong", "cred_weak")
    secretish = rnd or f.get("gibberish")
    if c.generators == {"G5"} and n < 16:
        ev.append(("g5_short", -1))
    # a word cut out of a longer literal only inherits the literal's name when it looks like a secret itself
    piece = not (c.generators & {"G1", "G3", "G4", "G9"}) and not prose
    if sem == "cred_strong" and (not piece or rnd or f.get("pw_shape")):
        ev.append(("cred_ident", 3))
    elif sem == "cred_weak" and (rnd or f.get("gibberish")):
        ev.append(("weak_cred_ident", 2))
    elif sem == "cred_hint" and (secretish or _hint_value(c, f)):
        ev.append(("hint_ident", 2))
    elif "G3" in c.generators and sem in ("none", "neutral", "id") and not prose and (secretish or f.get("pw_shape")):
        ev.append(("g3_assignment", 2))
    elif c.kind == "token" and "G2" in c.generators:
        ev.append(("token_like", 3))
    pair = _pair_role(c, f) if prose else ""
    prose_sig = False
    core = v.strip("*_`~.,;:!?\"'()[]")
    left = f.get("left", "")
    prose_assign = prose and bool(RE_PROSE_ASSIGN.search(left[-8:])) and bool(RE_PROSE_SIG.search(left[-80:])) \
        and f.get("dict_share", 1) == 0.0 and n >= 6
    wordish = prose and pair != "second" and not prose_assign and not rnd and bool(core) and (
        bool(re.fullmatch(r"[A-Za-z_]+[:=][\d.]+", core)) or
        core.isalpha() or bool(re.fullmatch(r"[A-Za-z_$][\w$]*(?:(?:\.|::|->|/|-|_|:)[A-Za-z_$][\w$]*)*", core)
                               and sum(ch.isdigit() for ch in core) <= 1))
    if prose:
        lw = f.get("left", "")[-80:] + " " + f.get("right", "")[:40]
        multiword = bool(f.get("spaces")) and not rnd
        short_ok = n >= 8 or (n >= 4 and _quoted(f) and any(ch.isalpha() for ch in v)
                              and any(not ch.isalpha() for ch in v))
        if RE_PROSE_SIG.search(lw) and not wordish and not multiword and short_ok:
            prose_sig = True
            ev.append(("prose_signal", 3))
        if wordish and not _quoted(f):
            if sem in ("cred_strong", "cred_hint") and _text_credential_slot(c, f):
                ev.append(("text_credential_slot", 3))
            else:
                ev.append(("prose_word", -3))
        elif multiword:
            ev.append(("prose_phrase", -2))
    pos = ""
    if c.syntax_role in ("string_literal", "cli_arg", "config_value") and (not cred_ident or "G9" in
                                                                            c.generators):
        pos = positional_role(c)
        f["positional"] = pos
        if pos == "password":
            ev.append(("positional_password", 3))
        elif pos == "user":
            ev.append(("positional_user", -3))
        elif pos == "after":
            ev.append(("positional_after", -2))
    if piece and c.syntax_role == "string_literal" and n >= 6 \
            and RE_EMB_COMMENT_LINE.match(left) and RE_PROSE_ASSIGN.search(left[-8:]) \
            and RE_PROSE_SIG.search(left[-80:]) and f.get("dict_share", 1) == 0.0 \
            and any(ch.isalpha() for ch in v) and not F.code_syntax(v, strong=True):
        # "// staging login is <value>" written as a comment line of a template inside a literal: the same
        # sentence as in a real comment, so the same evidence as there (no dictionary word in the value)
        prose_sig = prose_assign = True
        ev.append(("prose_signal", 3))
    if prose_assign and prose_sig:
        ev.append(("prose_assignment", 2))
    if pair == "second" and prose_sig:
        ev.append(("pair_second", 2))
    elif pair == "first" and _userish(v):
        ev.append(("pair_first_user", -4))
    dec_cls = f.get("decoded_class")
    dec = f.get("decoded") or ""
    if dec_cls in ("userpass", "token"):
        ev.append(("decoded_secret", 4))
    if rnd and prose and not prose_sig and n < 24:
        rnd = False                       # a random-looking word in prose without any credential signal
    if rnd:
        ev.append(("random", 2))
    elif dec and c.encoding and (F.is_random(dec) or F.pw_shape(dec)):
        ev.append(("decoded_random", 2))
    elif (f.get("pw_shape") or f.get("gibberish")) and (sem == "cred_strong" or prose_sig or pos == "password"
                                                         or pair == "second"):
        ev.append(("pw_form", 2))
    elif sem not in ("cred_strong",) and c.syntax_role in ("string_literal", "config_value") and n >= 8 \
            and f.get("classes", 0) >= 4 and not F.code_like(v) and not f.get("spaces") and f.get("shape") == "other" \
            and any(ch in "!@#$%^&*?+=~§€" for ch in v) and "/" not in v:
        ev.append(("pw_form_strong", 2))       # upper, lower, digit and symbol in one literal
    if sem == "cred_strong" and not piece and not prose and not rnd and c.syntax_role in ("string_literal", "config_value") \
            and re.fullmatch(r"[A-Za-z]{6,24}[0-9]{0,4}", v) and F.letter_noise(v):
        ev.append(("cred_letter_noise", 3))    # password = "kqzvbw": letters no word has, under an explicit credential name
    if sem == "cred_strong" and f.get("shape") == "uuid":
        ev.append(("uuid_token", 2))
    words = v.split()
    if not rnd and (len(words) >= 2 and all(RE_TEXT_WORD.fullmatch(w) for w in words)) or (
            len(words) == 1 and not rnd and re.fullmatch(r"[^\W\d_]{3,}[:…]", v)):
        ev.append(("message_text", -3))           # UI text in any language, labels ending in ':'
    if not rnd and set(f.get("ident_words") or ()) & UI_WORDS:
        ev.append(("ui_text_key", -3))
    low = v.lower()
    if not rnd and any(w in low for w in ("password", "passwort", "secret", "token", "apikey")):
        ev.append(("contains_cred_word", -2))
        if RE_CODE_IDENT.fullmatch(v) or RE_CAMEL.fullmatch(v):
            ev.append(("named_like_secret", -2))    # jicofo_secret_test, dockerhubPassword: names
    if c.encoding and dec and dec_cls not in F.HARMLESS_DECODED:
        ev.append(("encoded_disguise", 1))
    mixed_hex = _mixed_case_hex(c, f)
    if mixed_hex:
        ev.append(("mixed_case_hex", 4))     # no digest or constant: scrambled-case key material
    elif rnd and sem == "none" and f.get("alpha") == "hex" and not prose and not c.encoding and not pos:
        ev.append(("anonymous_hex", -2))     # hex constants without any name: digests, primes, fixtures
    elif sem in ("neutral", "none", "id", "cred_hint") and rnd and not f.get("file_hash_ctx"):
        ev.append(("neutral_random", 1))
    elif sem in ("neutral", "none", "cred_hint") and f.get("gibberish") and n >= 8 and not rnd and \
            c.syntax_role in ("string_literal", "config_value") and F.vowel_ratio(v) < 0.2 and "G1" in c.generators:
        ev.append(("gibberish_value", 2))
    elif sem in ("neutral", "none", "cred_hint") and f.get("noisy") and n >= 8 and not rnd and \
            c.syntax_role in ("string_literal", "config_value") and "G1" in c.generators:
        ev.append(("letter_noise", 2))        # obfuscated random letters: vowels present, pairs impossible
    if f.get("value_under_cred") and not cred_ident and n >= 6 and secretish:
        ev.append(("value_under_cred", 2))
    if _not_a_digest(c, f):
        ev.append(("not_a_digest", 4))         # the hash name is a disguise: the value is no digest encoding
    elif not mixed_hex:
        if sem == "metadata" and rnd and RE_AWS_KEY_ID_SHAPE.fullmatch(v):
            # 20-21 random upper-case letters and digits is the AWS access-key / IAM unique-id format; under userId,
            # RoleId and the like it is the id of a credential, not a record number or slug (those rarely have it)
            ev.append(("aws_key_id_shape", 4))
        elif sem == "metadata":
            ev.append(("metadata_ident", -4))
        if _hash_shaped(v, f) and _hash_context(c, f):
            ev.append(("hash_context", -4))
    if f.get("spaces") and f.get("dict_share", 0) >= 0.6 and not any(ch.isdigit() for ch in v):
        ev.append(("sentence_form", -3))
    elif (f.get("spaces") and f.get("dict_share", 0) >= 0.4) or (f.get("dict_share", 0) >= 0.75 and not rnd
                                                                   and f.get("dict_words", 0) >= 1):
        ev.append(("dictionary_phrase", -2))
    passphrase_arg = pos == "password" and _passphrase(v)
    if passphrase_arg:
        ev.append(("positional_passphrase", 2))   # open_conn(host, port, user, "word.word.word"): consumed as a password
    # the password slot of "login: <user> / <this>" after a credential signal holds passphrases built from words
    # (snake_case, dotted, dashed), not identifiers: no name penalty there
    named = sem != "cred_strong" and not rnd and not f.get("gibberish") and f.get("shape") not in ("uuid",) \
        and not passphrase_arg and not (pair == "second" and prose_sig)
    if named and (re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*)+", v) and sum(ch.isdigit() for ch in v) <= 2
                  and f.get("dict_share", 0) >= 0.5
                  or (F.RE_DOTTED_IDENT.fullmatch(v) and "." in v and all(
                      len(s) <= 12 or F.wordlike_share(s) >= 0.5 for s in v.split(".")))):
        ev.append(("identifier_value", -3))
    elif named:
        segs = [s for s in re.split(r"[-_.:]", v) if s]
        if (len(segs) >= 3 and sum(1 for s in segs if len(s) <= 4) > len(segs) / 2) or (
                len(segs) >= 2 and any(s.lower() in KEY_NAME_PARTS for s in segs)):
            ev.append(("name_value", -3))          # NAME_part-part-part, group-1-pub: names, not phrases
    hidden = _hidden_word(c, f, dec, dec_cls)
    if hidden:
        ev.append(("decoded_noise", 5))
    elif dec_cls == "plain" and not cred_ident:
        ev.append(("decoded_plain", -4))
    il = (f.get("ident_orig") or "").lower()
    vl = v.lower()
    if il and (vl == il or vl.replace("-", "_") == il.replace("-", "_")):
        ev.append(("value_is_identifier", -5))
    elif F.RE_ENVNAME.match(v):
        ev.append(("value_is_envname", -5))
    if f.get("value_places", 0) > 20:
        ev.append(("frequent_value", -2))
    if sem == "crypto_public":
        ev.append(("crypto_public_field", -3))
    win = f.get("left", "")[-100:] + " " + f.get("right", "")[:60]
    if RE_EXAMPLE_CTX.search(win):
        ev.append(("example_context", -3))
    if f.get("role") == "lockfile" and not cred_ident:
        ev.append(("bulk_file", -2))
    if not rnd and not cred_ident and not prose_sig and pos != "password" and n < 8 and not dec_cls:
        ev.append(("short_plain", -1))


# ----------------------------------------------------------------------------------------------------------
# domain decisions (spec 8.6)
# ----------------------------------------------------------------------------------------------------------

VERSION_WORDS = frozenset({"version", "versions", "ver", "release", "build", "firmware", "revision", "semver",
                           "kernel", "oid", "mib"})
CONFIG_FMTS = frozenset({"conf", "yaml", "env", "ini", "properties", "toml", "hcl", "dockerfile"})
RE_LOCAL_NEAR = re.compile(r"(?i)\b(?:local(?:ly)?|docker|localhost|dev(?:elopment)?|default|loopback|example|sample"
                           r"|e\.g\.)\b[^.;!?]*$")


def _deployment_config(c: Candidate, f: dict) -> bool:
    """A value of a configuration file (docker-compose, .env, .conf, .ini, properties, toml, terraform): the
    place where a concrete private address describes the own network. Private addresses in code literals, test
    fixtures, API models, comments and prose are examples, captured output or test data (spec 8.6 refined by the
    tuning folds: no private address outside configuration values was labelled there)."""
    return f.get("fmt") in CONFIG_FMTS and c.syntax_role in ("config_value", "string_literal", "cli_arg")


def _ip_outside_config(c: Candidate, ctx: str, rule: str) -> None:
    if RE_IP_INTERNAL_SIG.search(ctx) and not RE_IP_EXTERNAL_SIG.search(ctx):
        return _grey(c, rule, 3)                  # "our bastion is 10.x": let Mellum read the sentence
    return _final(c, "SAFE", rule)


def _decide_ip(c: Candidate, f: dict, P: Prof, value: str | None = None) -> None:
    v = (value or c.value).strip().strip("[]")
    ip, _port = F.parse_ip(v)
    if ip is None:
        m = re.match(r"(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)", v)
        ip = F.parse_ip(m.group(1))[0] if m else None
    if ip is None:
        return _final(c, "SAFE", "not_an_ip")
    if value is None and not f.get("narrow"):
        m = re.match(r"\[?(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\]?(?=:\d)", c.value) or \
            re.match(r"\[([0-9a-fA-F:.]+)\](?=:\d)", c.value)
        if m:
            f["narrow"] = [(m.start(1), m.end(1), "ip")]     # 10.1.2.3:8080 -> mask the address, keep the port
    left = f.get("left", "")
    # only positive version / OID context makes a dotted quad a version: a metadata-like name such as
    # backup_endpoint or db_host_name says nothing about the value being an address or not
    if RE_VERSION_CTX.search(left[-30:]) or v.startswith(("1.3.6.1", "2.5.4", "1.2.840")) or set(
            f.get("ident_words") or ()) & VERSION_WORDS or re.search(
            r"(?i)\boid|_oid|oid_|object.?identifier", left[-80:] + " " + c.identifier):
        return _final(c, "SAFE", "version_like")
    ctx = _ctx(c)
    if isinstance(ip, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        if P.own(ip):
            return _final(c, "SECRET", "profile_own_net")
        if str(ip) in GENERIC_NETS or (ip.version == 4 and ip.prefixlen <= 8) or ip.prefixlen == 0:
            return _final(c, "SAFE", "generic_net")
        if any(ip.version == d.version and ip.subnet_of(d) for d in DOC_NETS) or ip.is_loopback \
                or ip.is_link_local or ip.is_multicast:
            return _final(c, "SAFE", "reserved_net")
        if P.external(ip):
            return _final(c, "SAFE", "profile_external")
        if ip.is_private:
            if ip.prefixlen <= 16 and re.search(r"(?i)docker|local|default|example|kube|pod|service|cni", ctx):
                return _final(c, "SAFE", "local_default_net")
            # a private range is the default of every VPC template, docker network and allowlist sample: it
            # names no one's network unless the repo's own docs claim it (profile_own_net above). Only a single
            # address (/32, /128) in a deployment value says as much as a private address does.
            if not _deployment_config(c, f) or ip.num_addresses > 1:
                return _ip_outside_config(c, ctx, "private_subnet_example")
            return _final(c, "SECRET", "private_subnet")
        addr = ip.network_address
    else:
        addr = ip
        if P.own(ip):
            return _final(c, "SECRET", "profile_own_ip")
        if P.external(ip):
            return _final(c, "SAFE", "profile_external")
    s = str(addr)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved \
            or s in ("255.255.255.255", "169.254.169.254"):
        return _final(c, "SAFE", "reserved_ip")
    if any(addr.version == d.version and addr in d for d in DOC_NETS):
        return _final(c, "SAFE", "documentation_range")
    if s in LOCAL_DEFAULT_IPS and (RE_LOCAL_NEAR.search(left[-40:]) or not re.search(
            r"(?i)bastion|\bprod\b|production|\bour\b|vpn|office", ctx)):
        return _final(c, "SAFE", "local_default")   # "... in local docker it is 172.17.0.1": its own clause decides
    octets = s.split(".")
    if s in WELL_KNOWN_PUBLIC_IPS or s in PLACEHOLDER_IPS or (len(octets) == 4 and len(set(octets)) == 1):
        return _final(c, "SAFE", "well_known_public")
    if addr.is_private or (addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10")):
        if not _deployment_config(c, f):
            return _ip_outside_config(c, ctx, "private_ip_example")
        return _final(c, "SECRET", "private_ip")
    internal = bool(RE_IP_INTERNAL_SIG.search(ctx))
    external = bool(RE_IP_EXTERNAL_SIG.search(ctx))
    if internal and not external:
        return _final(c, "SECRET", "public_ip_internal_signal")
    if external and not internal:
        return _final(c, "SAFE", "public_ip_external_signal")
    return _grey(c, "public_ip_unknown", 3)


# a label (or label part) that marks a fixture, a tutorial or a vendor's documentation name: github-test.local,
# api.example1.com, harbor.test.com, dc01.contoso.local, mail.domain.com
TEST_LABEL_TOKENS = frozenset({"test", "tests", "testing", "example", "examples", "demo", "sample", "samples",
                               "dummy", "fake", "mock", "mocked", "contoso", "fabrikam", "domain", "yourdomain",
                               "mydomain", "yourcompany", "mycompany"})


def _test_host(labels: list[str]) -> bool:
    for lab in labels[:-1]:
        for t in re.split(r"[-_]", lab):
            if re.sub(r"\d+$", "", t) in TEST_LABEL_TOKENS:
                return True
    return False


def _private_dns_url_host(h: str, labels: list[str], c: Candidate) -> bool:
    """The authority of a URL (scheme://host) with four or more labels under a TLD that does not exist publicly:
    a name only a private DNS zone resolves (bucket.region.store.corp-zone), i.e. an internal endpoint. Two- and
    three-label names under a made-up TLD are mostly stand-ins (myrepo.com.git, host.fake.tld) and stay; so does
    any name with a stand-in or test word in it (only.for.this.repo.url)."""
    if len(labels) < 4:
        return False
    toks = {re.sub(r"\d+$", "", t) for lab in labels for t in re.split(r"[-_]", lab)}
    if toks & (STANDIN_HOST_TOKENS | TEST_LABEL_TOKENS):
        return False
    if any(lab in ("com", "net", "org", "edu", "gov") for lab in labels[1:-1]):
        return False                      # a public domain with a suffix glued on (acme.com.git): no private zone
    if labels[0] in ("com", "org", "net", "io", "de", "edu", "gov", "uk", "fr"):
        return False                      # a reverse-DNS class or package name (//com.acme.ext.Plugin)
    lt = (c.line_text or "").lower()
    return bool(re.search(r"(?<![\w+.-])(?!file:)[a-z][a-z0-9+.-]*://(?:[^\s/@\"'`<>]*@)?" + re.escape(h)
                          + r"(?![\w.-])", lt))


RE_API_VERSION = r"v\d+(?:(?:alpha|beta)\d+)?"


def _api_group(h: str, c: Candidate, path_form: bool) -> bool:
    """A Kubernetes API group (apiVersion: monitoring.acme.io/v1, an apiGroups list, gvr("x.k8s.io", "v1beta1"))
    is a reverse-DNS name space for resource kinds, never contacted.

    Two strengths. ``path_form`` False: the forms only Kubernetes writes (a value under apiGroups or apiVersion,
    a host literal whose next argument is a version); they hold whatever the name looks like. ``path_form``
    True: a scheme-less host followed by /vN, which an endpoint can be written as too (api.int.<company>.com/v1),
    so the caller asks for it only after the checks for internal hosts."""
    lt = c.line_text or ""
    e = re.escape(h)
    if not path_form:
        if re.search(r"(?i)api_?(?:groups|version)", f"{c.identifier} {c.key_path}"):
            return True
        if not re.search(r"(?i)[\"']v\d", lt):
            return False
        return bool(re.search(r"(?i)" + e + r"[\"']\s*,\s*[\"']" + RE_API_VERSION + r"[\"']", lt))
    if "/v" not in lt.lower():
        return False                  # cheap exit: no version on the line
    return bool(re.search(r"(?i)(?<![/\w.-])" + e + r"/" + RE_API_VERSION + r"\b", lt))


def host_verdict(h: str, c: Candidate | None, f: dict, P: Prof) -> tuple[str, str]:
    """-> (SAFE|SECRET|H|N, rule) for a bare hostname."""
    h = h.lower().rstrip(".")
    if h.startswith("*."):
        h = h[2:]
    if not F.RE_HOSTNAME.match(h):
        return "SAFE", "not_a_host"
    labels = h.split(".")
    reg = F.registrable(h)
    if h == "localhost" or labels[-1] in ("example", "test", "invalid", "localhost") or reg in (
            "example.com", "example.org", "example.net", "example.de", "example.edu"):
        return "SAFE", "reserved_host"
    if F.looks_like_filename(h):
        return "SAFE", "not_a_host"
    internal_suffix = bool(RE_INTERNAL_SUFFIX.search(h))
    if not F.valid_tld(h) and not internal_suffix:
        if c is not None and _private_dns_url_host(h, labels, c):
            return "SECRET", "private_dns_url_host"
        return "SAFE", "not_a_host"
    if len(labels) >= 3 and labels[0] in ("com", "org", "net", "io", "de", "edu", "gov", "uk", "fr"):
        return "SAFE", "package_name"
    if c is not None and _api_group(h, c, False):
        return "SAFE", "api_group"
    if h in P.pub:
        return "SAFE", "profile_public_exception"
    if P.ext_host(h):
        return "SAFE", "profile_external"
    if h in P.zones and h not in P.ihosts:
        return "SAFE", "internal_zone_name"      # the zone's name in docs, not one of its hosts
    if h in ("cluster.local", "svc.cluster.local", "home.arpa", "localdomain", "local", "internal", "lan",
             "corp", "intranet"):
        return "SAFE", "generic_internal_suffix"
    # the cloud metadata service and the docker host alias are the same name in every installation; a repo
    # that calls them "internal" in its docs (SSRF notes, compose guides) does not make them its own hosts
    if h in WELL_KNOWN_INTERNAL_NAMES:
        return "SAFE", "well_known_internal_name"
    if h in P.ihosts or P.in_zone(h):
        return "SECRET", "profile_internal"
    local_suffix = bool(RE_LOCAL_SUFFIX.search(h))
    if RE_AWS_SERVICE_PRINCIPAL.fullmatch(h):
        return "SAFE", "aws_service_principal"
    if RE_PRIVATE_CLOUD.search(h) and not local_suffix:
        return "SECRET", "private_cloud_endpoint"
    if _test_host(labels):
        return "SAFE", "test_host"
    sub = labels[:-len(reg.split("."))]
    toks = set()
    for lab in sub:
        for t in re.split(r"[-_]", lab):
            t = re.sub(r"\d+$", "", t)
            if t:
                toks.add(t)
    if toks & INTERNAL_LABELS or any(lab.endswith(("-internal", "-intern", "-int")) for lab in labels):
        return "SECRET", "internal_name"
    if internal_suffix and local_suffix:
        # .local / .lan / .localdomain / cluster.local alone name a machine on some LAN or a pod in some cluster:
        # tutorials, test fixtures and captured output use them; no such name was labelled on the tuning folds.
        # A production / staging label still makes it worth a look.
        alltoks = {re.sub(r"\d+$", "", t) for lab in labels[:-1] for t in re.split(r"[-_]", lab)}
        if alltoks & INTERNAL_LABELS:
            return "SECRET", "internal_name"
        if alltoks & PROD_LABELS or (c is not None and _deployment_config(c, f)):
            return "H", "local_env_host"      # a production label or a deployment config value: Mellum reads it
        return "N", "local_suffix_host"
    if internal_suffix:
        return "SECRET", "internal_name"
    # only now: a host the repo's own profile, an internal suffix or an internal label marks as internal stays
    # internal, also when a version path follows it (api.int.<company>.com/v1 is an endpoint, not an API group)
    if c is not None and _api_group(h, c, True):
        return "SAFE", "api_group"
    public_domains = F.wordlist("public_domains")
    if reg in public_domains or h in public_domains:
        return "SAFE", "public_domain"
    infra = toks & (F.wordlist("infra_labels") | ENV_LABELS) - F.wordlist("public_labels")
    if P.is_org(reg):
        if infra:
            return "SECRET", "org_infra_host"
        if not sub or (sub and sub[0] in F.wordlist("public_labels")) or (
                len(sub) == 1 and sub[0] in ("api", "app", "auth", "login", "id", "sso", "mail")):
            return "SAFE", "org_public_host"
        return "H", "org_unknown_host"
    tld = labels[-1]
    in_docs = bool(f.get("fmt") in ("markdown",) or f.get("role") == "docs")
    # a purely public label (billing.x.com, status.x.com) vetoes; payments-replica.x.cloud names a database
    pub_labels = F.wordlist("public_labels")
    public_label = any(lab in pub_labels or (set(re.split(r"[-_]", lab)) <= pub_labels) for lab in sub)
    if infra and not in_docs and not public_label and (len(tld) == 2 or tld in COMMON_GTLDS):
        return "H", "unknown_infra_host"
    return "N", "unknown_domain"


def _host_from(v: str) -> tuple[str, int]:
    """Hostname inside a value (strip scheme, userinfo, port, path) -> (host, offset in v)."""
    m = F.RE_HOST_IN.search(v)
    if not m:
        return "", -1
    return m.group(0), m.start()


RE_URL_USERINFO_PW = re.compile(r"://[^\s/@:\"'`]+:([^\s/@\"'`]+)@$")
RE_URL_QUERY_CRED = re.compile(
    r"(?i)[?&;][\w.\-]*(?:token|secret|passw(?:or)?d|pwd|signature|sig|api[_\-]?key|access[_\-]?key|auth)=([^&#\s\"'`]{8,})")
RE_URL_CRED_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|[<\[{$%].*|your.*|my.*|example.*|changeme|passw(?:or)?d|passwd|secret|token|pass|pw|key|"
    r"api_?key|null|none|test|foo|bar|redacted)$")


def _url_credential(c: Candidate, f: dict, h: str, off: int) -> bool:
    """True when the URL around host h carries a real-looking credential: user:password@ in front of the host or a
    token-like query parameter behind it. Such a host is somebody's private endpoint, not a public site."""
    v = c.value
    before = f.get("left", "") + v[:off]
    after = v[off + len(h):] + f.get("right", "")
    line = c.line_text or ""
    i = line.find(v)
    if i >= 0:
        before = line[max(0, i - 200):i] + v[:off]
        after = line[i + off + len(h):i + off + len(h) + 600]
    m = RE_URL_USERINFO_PW.search(before)
    if m and not RE_URL_CRED_PLACEHOLDER.match(m.group(1)):
        return True
    url_rest = re.split(r"[\s\"'`<>]", after, maxsplit=1)[0]
    m = RE_URL_QUERY_CRED.search(url_rest)
    return bool(m and not RE_URL_CRED_PLACEHOLDER.match(m.group(1)))


def _decide_host(c: Candidate, f: dict, P: Prof) -> None:
    v = c.value
    left = f.get("left", "")
    if left.endswith("@") and c.kind == "host" and not re.search(r"://[^\s/\"'`]*@$", left):
        return _final(c, "SAFE", "email_domain")    # user@host; scheme://user:pw@host is a URL, judged below
    h, off = (v, 0) if F.RE_HOSTNAME.match(v) else _host_from(v)
    if not h:
        return _final(c, "SAFE", "not_a_host")
    verdict, rule = host_verdict(h, c, f, P)
    if (h, off) != (v, 0):
        f["narrow"] = [(off, off + len(h), "host")]
    if verdict == "H" and rule in ("unknown_infra_host", "org_unknown_host") and _url_credential(c, f, h, off):
        verdict, rule = "SECRET", "host_with_url_credential"
    if verdict == "N" and rule == "unknown_domain" and (h, off) == (v, 0) and _passphrase(h) and (
            f.get("sem") in ("cred_strong", "cred_hint") or (_pair_role(c, f) == "second" and RE_PROSE_SIG.search(
                f.get("left", "")[-80:]))):
        return _grey(c, "passphrase_like_host", 3)   # STAGING_SECRET = "word.word.word.tld": a passphrase
    if verdict in ("SAFE", "SECRET"):
        return _final(c, verdict, rule)
    if verdict == "N":
        c.evidence.append((rule, 0))
        f["rule"] = rule
        return _route(c)
    return _grey(c, rule, 3)


def _norm_email(v: str) -> str:
    s = RE_OBFUSC_DOT.sub(".", v)
    s = RE_OBFUSC_AT.sub("@", s, count=1)
    return s.strip().strip("<>").lower()


def _personal_local(local: str, P: Prof) -> bool:
    parts = [p for p in re.split(r"[._-]", local) if p]
    firsts = F.wordlist("first_names")
    if len(parts) == 2 and all(p.isalpha() for p in parts) and len(parts[1]) >= 2:
        return len(parts[0]) >= 1
    if re.fullmatch(r"[a-z]{3,}\d{1,4}", local):
        return True
    for k in range(3, min(len(local), 12)):
        if local[:k] in firsts and len(local) - k >= 3 and local[k:].isalpha():
            return True
    return local in firsts


def _decide_email(c: Candidate, f: dict, P: Prof) -> None:
    e = _norm_email(c.value)
    if "@" not in e:
        return _grey(c, "email_unparsed", 3)
    local, _, dom = e.rpartition("@")
    local = local.split("+")[0]
    labels = dom.split(".")
    reg = F.registrable(dom) if "." in dom else dom
    # user@localhost.localdomain is delivered to the machine itself: a container or test mailbox, nobody's address
    if labels[-1] in ("example", "test", "invalid", "localhost", "local", "localdomain") or "localhost" in labels \
            or reg.startswith("example.") or \
            _test_host(labels) or \
            dom in ("example.com", "example.org", "example.net") or \
            re.match(r"(?:my|your|some|foo|bar)(?:company|domain|corp|org|site|server|host|mail)\b", reg) or \
            local in ("myname", "yourname", "me", "you", "someone", "somebody", "username", "name", "foo", "bar",
                      "foobar", "test", "user", "email", "mail", "your.name", "first.last", "firstname.lastname",
                      "john.doe", "jane.doe"):
        return _final(c, "SAFE", "example_email")
    if RE_LICENSE.search((c.line_text or "")[:400]):
        return _final(c, "SAFE", "license_author")
    if local in ("git", "hg", "svn") or len(local) == 1:
        return _final(c, "SAFE", "example_email")     # git@host: an SSH remote, a@b.com: a placeholder
    roles = F.wordlist("role_mailboxes")
    head = re.split(r"[._+-]", local)[0]
    if local in roles or (head in roles and not _personal_local(local, P)):
        return _final(c, "SAFE", "role_mailbox")
    if local in P.people_locals:
        c.features["pii_fictional"] = True
        return _final(c, "SAFE", "fictional_person_email")
    if "noreply" in dom or "no-reply" in local or local.endswith(("bot", "-bot", "[bot]")) or \
            dom.endswith("noreply.github.com"):
        return _final(c, "SAFE", "bot_mailbox")
    if RE_FICTIONAL_CTX.search(f.get("left", "")[-100:] + " " + f.get("right", "")[:60]):
        c.features["pii_fictional"] = True
        return _final(c, "SAFE", "fictional_context")
    freemail = dom in F.wordlist("freemail")
    personal = _personal_local(local, P)
    if freemail or (personal and (P.is_org(reg) or reg not in F.wordlist("public_domains"))):
        c.features["pii_personal"] = True
        return _final(c, "SECRET", "personal_email")
    # unknown non-role address: in labelled data such lines are either PII or exempt from collateral
    return _grey(c, "email_unknown", S_MIN)


def _fictional_phone(digits: str) -> bool:
    nat = digits[1:] if digits.startswith("1") and len(digits) == 11 else digits
    if "55501" in nat[:8] or nat.startswith("555") and len(nat) <= 8:
        return True
    if "2079460" in digits or "7700900" in digits or "1632960" in digits or "1134960" in digits:
        return True
    tail = digits[-7:]
    # 0000000, 1234567, binary masks; two digits alone (a tail like 4445444) still make a real number
    if RE_SEQ_DIGITS.search(digits) or len(set(tail)) <= 1 or set(digits) <= {"0", "1"}:
        return True
    return False


def _person_on_line(c: Candidate, f: dict) -> bool:
    win = f.get("left", "") + " " + f.get("right", "")
    if RE_PERSON_CTX.search(win):
        return True
    firsts = F.wordlist("first_names")
    for m in re.finditer(r"\b([A-ZÄÖÜ][a-zäöüß]+)\s+[A-ZÄÖÜ][a-zäöüß]+", win):
        if m.group(1).lower() in firsts:
            return True
    for m in re.finditer(r"[\w.+-]+@[\w-]+\.[\w.-]+", win):
        local = m.group(0).split("@")[0].lower()
        if re.fullmatch(r"[a-z]+[._][a-z]+|[a-z]\.[a-z]+|[a-z]+\d{1,4}", local) and local not in \
                F.wordlist("role_mailboxes"):
            return True
    return False


def _decide_phone(c: Candidate, f: dict, P: Prof, fi: FileInfo | None = None) -> None:
    v = c.value
    digits = re.sub(r"\D", "", v)
    if len(digits) < 7 or len(digits) > 15:
        return _final(c, "SAFE", "not_a_phone")
    if v.isdigit() and not v.startswith("0") and len(v) in (10, 13):
        return _final(c, "SAFE", "timestamp_like")
    if F.RE_DATE.match(v) or F.RE_SEMVER.match(v):
        return _final(c, "SAFE", "not_a_phone")
    if _fictional_phone(digits):
        return _final(c, "SAFE", "fictional_phone")
    if RE_FICTIONAL_CTX.search(f.get("left", "")[-100:]):
        c.features["pii_fictional"] = True
        return _final(c, "SAFE", "fictional_context")
    if _person_on_line(c, f):
        if f.get("role") == "test" and f.get("fmt") not in ("markdown", "text", "csv") and \
                not _person_near(c, fi):
            # phoneNumber: '(555) 201-7788' in a test of a phone formatter: the key says "phone", nothing says
            # whose. A person's record carries a name or an address on its own or a neighbouring line (CSV row,
            # JSON object); without one the number is judged like any phone without a person (phone_unknown)
            return _grey(c, "phone_unknown", 3)
        return _final(c, "SECRET", "phone_person_context")
    return _grey(c, "phone_unknown", 3)


RE_NAME_PAIR = re.compile(r"\b([A-ZÄÖÜ][a-zäöüß]+)\s+[A-ZÄÖÜ][a-zäöüß]+")
RE_EMAIL_ANY = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
# "first_name": "Ada", lastName = 'Roe', name: Ada Roe: a record field holding a capitalised name
RE_NAME_FIELD = re.compile(r"(?i:name|first|last|vorname|nachname|surname)\w*[\"']?\s*[:=]>?\s*[\"']?[A-ZÄÖÜ][a-zäöüß]")


def _person_near(c: Candidate, fi: FileInfo | None, radius: int = 4) -> bool:
    """A first-name-led name, a name field or an email address on the phone's line or up to `radius` lines
    around it."""
    if fi is None or not c.line or not fi.line_starts:
        return True                   # no file to look at: keep the line-based verdict
    lo = max(1, c.line - radius)
    hi = min(len(fi.line_starts), c.line + radius)
    text = fi.text[fi.line_span(lo)[0]:fi.line_span(hi)[1]]
    if RE_EMAIL_ANY.search(text) or RE_NAME_FIELD.search(text):
        return True
    firsts = F.wordlist("first_names")
    return any(m.group(1).lower() in firsts for m in RE_NAME_PAIR.finditer(text))


def _iban_ok(s: str) -> bool:
    s = re.sub(r"[\s-]", "", s).upper()
    if not RE_IBAN.fullmatch(s):
        return False
    r = s[4:] + s[:4]
    num = "".join(str(int(ch, 36)) for ch in r)
    try:
        return int(num) % 97 == 1
    except ValueError:
        return False


def _decide_iban(c: Candidate, f: dict, P: Prof) -> None:
    v = c.value
    if not _iban_ok(v):
        try:
            from .candidates.pii import iban_plausible
            plausible = iban_plausible(re.sub(r"[\s-]", "", v))
        except Exception:  # noqa: BLE001
            plausible = False
        if not plausible:
            return _final(c, "SAFE", "invalid_iban")
    compact = re.sub(r"[\s-]", "", v).lower()
    if compact in F.example_values() or v.lower() in F.example_values():
        return _final(c, "SAFE", "example")
    # only the IBAN's own clause: "pay X; the example account is Y" must not spare X
    left = re.split(r"[;.!?\n]\s", f.get("left", "")[-100:])[-1]
    right = re.split(r"[;!?\n]|\.\s|\.$", f.get("right", "")[:60])[0]
    win = left + " " + right + " " + c.identifier
    if re.search(r"(?i)example|sample|sandbox|dummy|fake|vendor docs|beispiel|muster", win):
        return _final(c, "SAFE", "example_context")
    return _final(c, "SECRET", "personal_iban")


_LINK_PART = r"(?:[^\[\]\n]|\[[^\[\]\n]*\])*"
RE_DATE_OR_CVE = re.compile(r"(?i)\bcve-\d{4}-\d{4,}\b"
                            r"|(?<!\d)(?:19|20)\d\d[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])(?!\d)"
                            r"|(?<!\d)(?:0?[1-9]|[12]\d|3[01])[./](?:0?[1-9]|1[0-2])[./](?:19|20)\d\d(?!\d)")


def _link_text_credit(name: str, lt: str) -> bool:
    """The name is part of a markdown link's text that points to a web page ("[Talk title - Jane Roe - 2019]
    (https://...)"): a reading list crediting the author of a published article, not a contact record."""
    if "](" not in lt or name not in lt:
        return False
    return bool(re.search(r"\[" + _LINK_PART + re.escape(name) + _LINK_PART + r"\]\(https?://", lt))


def _decide_person(c: Candidate, f: dict, P: Prof) -> None:
    name = " ".join(c.value.split())
    low = name.lower()
    if low in PLACEHOLDER_PEOPLE:
        c.features["pii_fictional"] = True
        return _final(c, "SAFE", "placeholder_person")
    if low in P.people:
        c.features["pii_fictional"] = True
        return _final(c, "SAFE", "fictional_person")
    lt = c.line_text[:400] if c.line_text else ""
    if RE_LICENSE.search(lt):
        return _final(c, "SAFE", "license_author")   # @author / Copyright lines credit public authors, mail or not
    if _link_text_credit(c.value, lt):
        return _final(c, "SAFE", "link_credit")
    win = f.get("left", "")[-100:] + " " + f.get("right", "")[:80]
    if RE_FICTIONAL_CTX.search(win):
        c.features["pii_fictional"] = True
        return _final(c, "SAFE", "fictional_context")
    words = name.split()
    common = F.wordlist("common_words")
    firsts = F.wordlist("first_names")
    name_field = f.get("fmt") == "csv" or bool(re.search(r"(?i)name|owner|contact|customer|person|kunde|"
                                                        r"employee|assignee|author", c.identifier + c.key_path))
    if len(words) < 2 or all(w.lower() in common for w in words) or not all(w[:1].isupper() for w in words) \
            or (firsts and words[0].lower() not in firsts and not name_field):
        return _final(c, "SAFE", "not_a_name")
    # dates and CVE ids are digit runs with dashes too, but no way to reach anyone (changelogs, result tables)
    win_nd = RE_DATE_OR_CVE.sub(" ", win)
    contact_on_line = bool(re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+|\+?\d[\d ()/-]{7,}\d", win_nd)) or bool(
        RE_ADDRESS_HINT.search(win_nd))
    if RE_PERSON_CTX.search(win + " " + c.identifier + " " + c.key_path) or contact_on_line or \
            f.get("fmt") == "csv" or (lt.lstrip().startswith("|") and lt.count("|") >= 3):
        c.features["pii_person"] = True
        return _final(c, "SECRET", "person_context")
    c.evidence.append(("person_unknown", 0))
    c.features["rule"] = "person_unknown"
    return _route(c)


def _decide_address(c: Candidate, f: dict, P: Prof) -> None:
    win = f.get("left", "")[-120:] + " " + f.get("right", "")[:80] + " " + c.identifier + " " + c.key_path
    if RE_FICTIONAL_CTX.search(win) or re.search(r"(?i)musterstra|musterweg|example|sample", c.value + win):
        return _final(c, "SAFE", "example_address")
    if RE_CONTRAST_LEFT.search(f.get("left", "")[-40:]):
        return _grey(c, "office_address", 1)     # "(home office, not the <address>)": the contrasted address
    if RE_HOME_CTX.search(win) or _person_on_line(c, f) and not RE_OFFICE_CTX.search(win):
        return _final(c, "SECRET", "home_address")
    if RE_OFFICE_CTX.search(win):
        return _grey(c, "office_address", 1)
    return _grey(c, "address_unknown", 3)


# ----------------------------------------------------------------------------------------------------------
# URLs as whole literals: decide by parts, mask only password / host
# ----------------------------------------------------------------------------------------------------------

RE_WEBHOOK_PATH = re.compile(
    r"hooks\.slack\.com/(?:services|workflows|triggers)/(?P<secret>[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]{8,})"
    r"|discord(?:app)?\.com/api/webhooks/(?P<secret2>\d+/[\w-]{20,})"
    r"|api\.telegram\.org/bot(?P<secret3>\d+:[\w-]{30,})"
    r"|outlook\.office\.com/webhook/(?P<secret4>[\w@/-]{30,})"
    r"|\.webhook\.office\.com/webhookb2/(?P<secret5>[\w@/-]{30,})")
RE_URL_PARTS = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?:(?P<userinfo>[^/?#\s@:]*(?::[^\s/]*)?)@)?"
                          r"(?P<host>\[[0-9a-fA-F:.]+\]|[^/?#:\s@]*)(?::(?P<port>\d+))?(?P<rest>[/?#]\S*)?")


def _decide_url(c: Candidate, f: dict, P: Prof) -> None:
    v = c.value
    m = RE_URL_PARTS.match(v)
    if not m:
        return _final(c, "SAFE", "url_reference")
    narrow = []
    grey_host = None
    ui = m.group("userinfo")
    if ui and ":" in ui:
        pw = ui.split(":", 1)[1]
        p0 = m.start("userinfo") + ui.index(":") + 1
        if pw and not _is_placeholder(pw, {}) and not _is_example(pw, {}) and \
                _url_password_plausible(pw, ui.split(":", 1)[0]):   # same test as the url_password rule
            narrow.append((p0, p0 + len(pw), "url_cred"))
    host = m.group("host") or ""
    if host:
        h0 = m.start("host")
        ip, _ = F.parse_ip(host.strip("[]"))
        if ip is not None:
            probe = Candidate(file=c.file, start=c.start + h0, end=c.start + h0 + len(host), value=host,
                              kind="ip", line_text=c.line_text, col=(c.col or 1) + h0, identifier=c.identifier,
                              key_path=c.key_path)
            probe.features = dict(f)
            probe.features.pop("narrow", None)
            _decide_ip(probe, probe.features, P, host)
            if probe.verdict == "SECRET":
                narrow.append((h0, h0 + len(host), "ip"))
            elif probe.tier == "H":
                grey_host = (h0, h0 + len(host), "ip")
        else:
            verdict, _rule = host_verdict(host, c, f, P)
            if verdict == "SECRET":
                narrow.append((h0, h0 + len(host), "host"))
            elif verdict == "H":
                grey_host = (h0, h0 + len(host), "host")
    rest = m.group("rest") or ""
    if rest:
        r0 = m.start("rest")
        wm = RE_WEBHOOK_PATH.search(host.lower() + rest)
        gi = next((i for i in range(1, 6) if wm and wm.group(i)), 0)
        if gi and not _is_example(rest, {}) and not F.low_complexity(wm.group(gi)):
            off = r0 + wm.start(gi) - len(host)
            narrow.append((off, off + len(wm.group(gi)), "token"))
        else:
            for sm in re.finditer(r"[^/?#&=;]{20,}", rest):
                if F.RE_TOKEN.match(sm.group(0)):
                    narrow.append((r0 + sm.start(), r0 + sm.end(), "token"))
    if rest and "=" in rest:
        r0 = m.start("rest")
        for qm in re.finditer(r"[?&;]([\w.-]{1,40})=([^&#\s]{6,})", rest):
            sem = F.ident_semantics(qm.group(1))[0]
            val = qm.group(2)
            if sem in ("cred_strong", "cred_weak") and not _is_placeholder(val, {}) and (
                    F.is_random(val) or F.pw_shape(val) or F.RE_TOKEN.match(val)):
                narrow.append((r0 + qm.start(2), r0 + qm.end(2), "credential"))
            elif F.RE_TOKEN.match(val):
                narrow.append((r0 + qm.start(2), r0 + qm.end(2), "token"))
    if narrow:
        f["narrow"] = narrow + ([grey_host] if grey_host else [])
        return _final(c, "SECRET", "url_parts")
    if grey_host:
        f["narrow"] = [grey_host]          # https://vault.<unknown org>/api/...: the host is the question
        return _grey(c, "url_grey_host", 3)
    return _final(c, "SAFE", "url_reference")


# ----------------------------------------------------------------------------------------------------------
# per-candidate classification
# ----------------------------------------------------------------------------------------------------------

def effective_kind(c: Candidate, f: dict) -> str:
    k = c.kind or "generic"
    shape = f.get("shape")
    if k in DOMAIN_KINDS or k in ("token", "private_key", "url_cred") or c.encoding:
        return k
    if shape == "url":
        return "url"
    if shape in ("ip", "cidr", "host", "email"):
        return shape
    return k


def _classify_generic(c: Candidate, f: dict, fi: FileInfo | None) -> None:
    safe = _hard_safe(c, f, fi)
    sec = _hard_secret(c, f, fi)
    if safe and sec:
        if safe in STRONG_SAFE or sec not in STRUCTURAL_SECRET:
            return _final(c, "SAFE", safe)
        return _final(c, "SECRET", sec)
    if safe:
        return _final(c, "SAFE", safe)
    if sec:
        return _final(c, "SECRET", sec)
    _evidence(c, f)
    _route(c)


RE_KV_SPLIT = re.compile(r"([A-Za-z_][\w.-]{0,40})=(?!=)(\S.*)\Z")


def _probe(c: Candidate, value: str, off: int, kind: str) -> Candidate:
    p = Candidate(file=c.file, start=c.start + off, end=c.start + off + len(value), value=value, kind=kind,
                  generators=set(c.generators), syntax_role=c.syntax_role, identifier=c.identifier,
                  key_path=c.key_path, line=c.line, col=(c.col or 1) + off, line_text=c.line_text,
                  quote=c.quote, raw=c.raw)
    p.features = F.compute(p, None, None)
    p.evidence = []
    return p


def _decide_kv(c: Candidate, f: dict, P: Prof, km) -> bool:
    """``name=value`` inside one token: decide on the value as if it were assigned to ``name`` and mask
    only the value. True when decided."""
    key, val, off = km.group(1), km.group(2), km.start(2)
    q = val[:1]
    if q in "\"'`" and len(val) > 2:
        end = val.find(q, 1)
        val = val[1:end] if end > 0 else val[1:]
        off += 1
    val = val.rstrip(";,&")
    if len(val) < 4:
        if "G1" not in c.generators or c.syntax_role in ("comment", "prose"):
            _final(c, "SAFE", "code_text")
            return True
        return False
    if F.RE_URL.match(val) or val.startswith("//"):
        p = _probe(c, val if not val.startswith("//") else "x:" + val, off, "generic")
        _decide_url(p, p.features, P)
        shift = off - (2 if val.startswith("//") else 0)
        if p.verdict == "SECRET" and p.features.get("narrow"):
            f["narrow"] = [(shift + a, shift + b, k) for a, b, k in p.features["narrow"] if shift + a >= off]
            _final(c, "SECRET", "kv_url")
        elif p.tier == "H" and p.features.get("narrow"):
            f["narrow"] = [(shift + a, shift + b, k) for a, b, k in p.features["narrow"] if shift + a >= off]
            _grey(c, "kv_url_grey_host", 3)
        else:
            _final(c, "SAFE", "kv_url_reference")
        return True
    p = _probe(c, val, off, "generic")
    p.identifier = key.lower()
    p.features = F.compute(p, None, None)
    p.evidence = []
    _classify_generic(p, p.features, None)
    pf = p.features
    if p.tier == "H" and c.kind == "credential" and c.syntax_role == "prose" and f.get("fmt") == "text" \
            and pf.get("alpha") == "hex" and len(val) >= 32 and pf.get("random") and pf.get("sem") == "neutral" \
            and {r for r, _ in p.evidence} <= _CAL_PLAIN_RANDOM | {"cal:hex_key_under_neutral_name"}:
        # the same class as hex_key_under_neutral_name in _calibration, written as one name=value token
        p.evidence.append(("cal:hex_key_under_neutral_name", 0))
        p.tier, p.verdict, p.verdict_source = "S", "SECRET", "rule"
    if p.tier in ("S", "H"):
        f["narrow"] = [(off, off + len(val), "credential")]
        c.evidence = list(p.evidence)
        c.features["rule"] = "kv_" + (p.features.get("rule") or "points")
        c.features["points"] = p.features.get("points")
        c.tier, c.verdict, c.verdict_source = p.tier, p.verdict, p.verdict_source
        return True
    if "G1" not in c.generators or c.syntax_role in ("comment", "prose"):
        _final(c, "SAFE", "code_text")
        return True
    return False


def _decide_encoded_domain(c: Candidate, f: dict, P: Prof, kind: str) -> None:
    dc = f.get("decoded_class")
    dec = (f.get("decoded") or "").strip()
    if dc in F.HARMLESS_DECODED or not dec or "\n" in dec:
        return _final(c, "SAFE", "harmless_decoded")
    p = _probe(c, dec, 0, kind)
    fn = {"ip": _decide_ip, "cidr": _decide_ip, "host": _decide_host, "email": _decide_email,
          "phone": _decide_phone, "iban": _decide_iban, "person": _decide_person,
          "address": _decide_address}[kind]
    fn(p, p.features, P)
    c.evidence = list(p.evidence)
    c.features["rule"] = p.features.get("rule", "")
    c.tier, c.verdict, c.verdict_source = p.tier, p.verdict, p.verdict_source


def _callee(c: Candidate) -> str:
    """Name of the call a literal sits in ('' if none); G9 stores it as the identifier."""
    lt = c.line_text or ""
    col = (c.col or 1) - 1
    if len(lt) > 4000 or "(" not in lt[:col]:
        return ""
    depth, i = 0, col - 1
    while i >= 0:
        ch = lt[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                m = re.search(r"([A-Za-z_$][\w$.]*)\s*$", lt[:i])
                return m.group(1) if m else ""
            depth -= 1
        i -= 1
    return ""


def classify_one(c: Candidate, fi: FileInfo | None, P: Prof, stats=None) -> None:
    f = F.compute(c, fi, stats)
    c.features = f
    c.evidence = []
    if "G9" in c.generators and c.identifier:
        callee = _callee(c).lower().replace(".", "").replace("_", "")
        ident = c.identifier.lower().replace("_", "").replace(".", "")
        if callee and (callee.endswith(ident) or ident.endswith(callee)):
            f["sem"], f["base_cred"] = "neutral", False      # a function name, not an assignment target
    kind = effective_kind(c, f)
    f["ekind"] = kind
    if c.encoding and kind in DOMAIN_KINDS:
        return _decide_encoded_domain(c, f, P, kind)
    if kind in ("generic", "credential"):
        if c.value.startswith("//") and F.RE_HOST_IN.match(c.value[2:]):
            p = _probe(c, "x:" + c.value, -2, "generic")
            _decide_url(p, p.features, P)
            if p.verdict == "SECRET" and p.features.get("narrow"):
                f["narrow"] = [(a - 2, b - 2, k) for a, b, k in p.features["narrow"] if a >= 2]
                return _final(c, "SECRET", "url_parts")
            if p.tier == "H" and p.features.get("narrow"):
                f["narrow"] = [(a - 2, b - 2, k) for a, b, k in p.features["narrow"] if a >= 2]
                return _grey(c, "url_grey_host", 3)
            return _final(c, "SAFE", "url_reference")
        km = RE_KV_SPLIT.match(c.value)
        if km and _decide_kv(c, f, P, km):
            return
    m = RE_SCHEME_VALUE.match(c.value) if kind in ("generic", "credential", "token") else None
    if m:
        tok = m.group(1)
        tf = {"shape": F.shape_of(tok), "decoded": F.try_decode(tok, F.alphabet_class(tok))[0]}
        if _is_placeholder(tok, tf) or _is_example(tok, tf) or F.RE_PLACEHOLDER.search(tok):
            return _final(c, "SAFE", "placeholder")
        bearer = c.value[:m.start(1)].strip().lower() == "bearer"
        if bearer and _jwt_header_only(tok):
            return _final(c, "SAFE", "harmless_decoded")
        # whatever decides this value in the end: the scheme word in front of it is never part of the mask
        f["narrow"] = [(m.start(1), m.end(1), "token")]
        if not F.code_like(tok) and len(tok) >= 12 and (F.is_random(tok) or F.RE_TOKEN.match(tok)) and (
                not bearer or _bearer_plausible(tok)):
            return _final(c, "SECRET", "bearer")
    if kind in ("ip", "cidr"):
        _decide_ip(c, f, P)
    elif kind == "host":
        _decide_host(c, f, P)
    elif kind == "email":
        _decide_email(c, f, P)
    elif kind == "phone":
        _decide_phone(c, f, P, fi)
    elif kind == "iban":
        _decide_iban(c, f, P)
    elif kind == "person":
        _decide_person(c, f, P)
    elif kind == "address":
        _decide_address(c, f, P)
    elif kind == "url":
        if _is_placeholder(c.value, f) or _is_example(c.value, f):
            _final(c, "SAFE", "placeholder")
        else:
            _decide_url(c, f, P)
    elif kind == "url_cred" and "://" in c.value:
        _decide_url(c, f, P)
    else:
        _classify_generic(c, f, fi)


def hard_safe(c: Candidate, fi: FileInfo | None, profile: RepoProfile | None = None) -> str:
    """Name of the hard SAFE rule that applies to ``c`` ('' if none). Used for Mellum '+' extras."""
    try:
        P = Prof(profile or RepoProfile())
        f = F.compute(c, fi, None)
        c.features = f
        kind = effective_kind(c, f)
        if kind in DOMAIN_KINDS or kind == "url":
            probe = Candidate(**{k: getattr(c, k) for k in ("file", "start", "end", "value", "kind",
                                                             "syntax_role", "identifier", "key_path", "line",
                                                             "col", "line_text", "decoded", "encoding")})
            classify_one(probe, fi, P)
            return probe.features.get("rule", "safe") if probe.verdict == "SAFE" else ""
        return _hard_safe(c, f, fi)
    except Exception:  # noqa: BLE001
        return ""


# ----------------------------------------------------------------------------------------------------------
# repo-level passes: split groups and homogeneous clusters
# ----------------------------------------------------------------------------------------------------------

def _group_pass(cands: list[Candidate]) -> None:
    groups: dict[str, list[Candidate]] = defaultdict(list)
    for c in cands:
        if c.group and is_split_or_pem(c):
            groups[c.group].append(c)
    for members in groups.values():
        if len(members) < 2:
            continue
        pem = any(m.kind == "private_key" or "G12" in m.generators for m in members)
        strong_safe = {id(m) for m in members if m.verdict == "SAFE" and m.features.get("rule") in STRONG_SAFE}
        if pem:
            if any(m.verdict == "SECRET" for m in members):
                for m in members:
                    if m.verdict != "SECRET":
                        m.evidence.append(("pem_group", 0))
                        m.tier, m.verdict, m.verdict_source = "S", "SECRET", "propagation"
            continue
        joined = next((m.decoded for m in members if m.decoded), "")
        jf = {"shape": F.shape_of(joined)} if joined else {}
        joined_secretish = bool(joined) and not F.code_like(joined) and jf.get("shape") in ("other", "ulid") and (
            F.is_random(joined, jf) or F.pw_shape(joined, jf.get("shape", "")) or len(joined) >= 6)
        cred = joined_secretish and any(
            m.features.get("sem") == "cred_strong" or (m.features.get("sem") in ("cred_weak", "cred_hint")
                                                       and F.is_random(joined)) for m in members)
        decoded = any(m.features.get("decoded_class") in ("userpass", "token") or
                      m.features.get("rule") == "decoded_token" for m in members)
        literal = _literal_split(members, joined)
        for m in members:
            if m.verdict_source == "rule" and m.features.get("rule"):
                continue                      # hard rule decided this part
            if literal:
                m.evidence.append(("split_literal", 0))
                m.tier, m.verdict, m.verdict_source = "S", "SECRET", "rule"
                continue
            if cred and not any(r == "split_cred" for r, _ in m.evidence):
                m.evidence.append(("split_cred", 3))
            if decoded and not any(r == "split_decoded" for r, _ in m.evidence):
                m.evidence.append(("split_decoded", 4))
            _route(m)
        if any(m.verdict == "SECRET" for m in members):
            for m in members:
                if m.verdict != "SECRET" and id(m) not in strong_safe:
                    m.evidence.append(("split_group", 0))
                    m.tier, m.verdict, m.verdict_source = "S", "SECRET", "propagation"


RE_LITERAL_PLUS = re.compile(r"[\"'`][ \t]*\+[ \t]*[A-Za-z@$]{0,2}[\"'`]")


def _literal_split(members: list[Candidate], joined: str) -> bool:
    """A value cut into string literals that are glued together again with '+' on the same line
    ("Kq7wz" + "pVr41x"), whose joined text has the form of a generated credential: 8 to 64 characters
    without spaces, no code and no words, letters mixed with digits or symbols, or random letters. Long texts
    are wrapped this way, and prefixes are joined to names ("https://" + host, "reset." + name); a short token
    of no words has no reason to be written in two halves except to keep it from being found as one value."""
    if len(members) < 2 or not (8 <= len(joined) <= 64) or any(ch.isspace() for ch in joined):
        return False
    parts = sorted(members, key=lambda m: m.start)
    first = parts[0]
    if any(m.syntax_role != "string_literal" or m.file != first.file or m.line != first.line or not m.col
           for m in parts):
        return False
    if any(m.value.endswith((":", "=")) for m in parts[:-1]):
        return False                      # "pw:" + value, "key=" + value: a label in front of the value
    text = first.line_text or ""
    for a, b in zip(parts, parts[1:]):
        gap = text[a.col - 1 + (a.end - a.start):b.col - 1]
        if not RE_LITERAL_PLUS.fullmatch(gap):
            return False
    if F.shape_of(joined) not in ("other", "ulid") or F.code_like(joined) or F.compound_cover(joined) >= 0.5:
        return False
    return bool(F.pw_shape(joined) or F.gibberish(joined) or F.letter_noise(joined) or F.is_random(joined))


def _lexer_group_pass(cands: list[Candidate]) -> None:
    """Pieces of one multi-line literal share a hash context: a digest split over lines stays a digest."""
    groups: dict[str, list[Candidate]] = defaultdict(list)
    for c in cands:
        if c.group and not is_split_or_pem(c):
            groups[c.group].append(c)
    for members in groups.values():
        if len(members) < 2 or not any(m.features.get("rule") == "hash_context" for m in members):
            continue
        for m in members:
            if m.tier == "H" and not any(r in ("cred_ident", "weak_cred_ident", "prose_signal") for r, _ in
                                         m.evidence) and m.features.get("alpha") in ("hex", "base64"):
                m.evidence.append(("group_hash_context", 0))
                m.tier, m.verdict, m.verdict_source = "N", "SAFE", "rule"


RE_PLUS_CONCAT = re.compile(r"^\s*\+\s*[\"']|[\"']\s*\+\s*$")


def _embedded_pem_line(c: Candidate) -> bool:
    """A piece of a PEM body that sits inside a program literal rather than in a key file or block scalar: the
    whole key escaped into one string ("-----BEGIN ...\\nMIIE...\\n...") or assembled line by line with
    explicit '+' concatenation. On all four dev folds no such piece was labelled (0 of about 1 200: test fixtures,
    published test vectors, API test calls), while keys as raw lines, block scalars or one literal per line were."""
    if "G1" in c.generators or c.syntax_role != "string_literal":
        return False
    lt = c.line_text or ""
    if "-----BEGIN" in lt and "\\n" in lt:
        return True
    return bool(RE_PLUS_CONCAT.search(lt))


def _embedded_pem_pass(cands: list[Candidate]) -> None:
    groups: dict[str, list[Candidate]] = defaultdict(list)
    for c in cands:
        if c.group.startswith("pem:") and (c.kind == "private_key" or "G12" in c.generators):
            groups[c.group].append(c)
    for members in groups.values():
        if members and all(_embedded_pem_line(m) for m in members):
            for m in members:
                m.evidence.append(("embedded_key_literal", 0))
                m.features["rule"] = "embedded_key_literal"
                m.tier, m.verdict, m.verdict_source = "N", "SAFE", "rule"


def is_split_or_pem(c: Candidate) -> bool:
    """Only G8 split parts and PEM bodies form decision groups; lexer groups of multi-line literals don't."""
    return "G8" in c.generators or "G12" in c.generators or c.kind == "private_key" or \
        c.group.startswith(("split:", "pem:"))


_CREDENTIAL_EVIDENCE = frozenset(("cred_ident", "weak_cred_ident", "hint_ident", "uuid_token", "positional_password",
                                  "prose_assignment", "pair_second", "decoded_secret", "split_cred", "token_like"))


def _homogeneous_pass(cands: list[Candidate], files: dict[str, FileInfo]) -> None:
    """Spec 8.7: homogeneous clusters of >= 20 members with a clear rule result need no Mellum."""
    from .cluster import cluster_key
    buckets: dict[tuple, list[Candidate]] = defaultdict(list)
    for c in cands:
        buckets[cluster_key(c, files.get(c.file))].append(c)
    for members in buckets.values():
        if len(members) < HOMOGENEOUS_MIN:
            continue
        hard = [m for m in members if m.tier == "H"]
        if not hard:
            continue
        if len(hard) == len(members):
            # all grey with one and the same weak evidence: anonymous constants (<= 2 points) with a benign signal
            # (lock file, frequent value, short piece) stay. A cluster of grey values with credential evidence, or
            # of random values with nothing benign about them, stays grey: repetition is no evidence (a test-vector
            # file repeats one field hundreds of times), and the whole cluster costs Mellum one item anyway.
            sigs = {tuple(sorted(r for r, _ in m.evidence)) for m in members}
            pts = {m.features.get("points", 3) for m in members}
            neg = {r for m in members[:1] for r, p in m.evidence if p < 0}
            sig = next(iter(sigs))
            if len(sigs) == 1 and len(pts) == 1 and pts.pop() <= 2 and not any(
                    r in _CREDENTIAL_EVIDENCE for r in sig) and (neg or "random" not in sig):
                for m in members:
                    m.evidence.append(("homogeneous_cluster", 0))
                    m.verdict, m.tier, m.verdict_source = "SAFE", "N", "cluster"
            continue
        decided = [m.verdict for m in members if m.tier in ("S", "N")]
        if len(decided) < 0.5 * len(members):
            continue
        top, cnt = Counter(decided).most_common(1)[0]
        if cnt < 0.9 * len(decided):
            continue
        for m in hard:
            if top == "SAFE" and any(r in _CREDENTIAL_EVIDENCE for r, _ in m.evidence):
                continue          # a credential-shaped value under a credential name needs its own verdict
            m.evidence.append(("homogeneous_majority", 0))
            m.verdict = top
            m.tier = "S" if top == "SECRET" else "N"
            m.verdict_source = "cluster"


def classify(cands: list[Candidate], files: dict[str, FileInfo], profile: RepoProfile) -> None:
    try:
        P = Prof(profile or RepoProfile())
    except Exception as exc:  # noqa: BLE001
        log(f"profile lookup failed: {type(exc).__name__}", "warn")
        P = Prof(RepoProfile())
    try:
        stats = F.RepoStats(cands, files)
    except Exception as exc:  # noqa: BLE001
        log(f"repo stats failed: {type(exc).__name__}", "warn")
        stats = None
    errors = 0
    for c in cands:
        try:
            classify_one(c, files.get(c.file), P, stats)
        except Exception:  # noqa: BLE001  never let a value reach a traceback
            errors += 1
            c.evidence = [("rule_error", 3)]
            c.tier, c.verdict, c.verdict_source = "H", "UNDECIDED", ""
    for what, fn in (("embedded key pass", lambda: _embedded_pem_pass(cands)),
                     ("group pass", lambda: _group_pass(cands)),
                     ("lexer group pass", lambda: _lexer_group_pass(cands)),
                     ("homogeneous pass", lambda: _homogeneous_pass(cands, files))):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            log(f"{what} failed: {type(exc).__name__}", "warn")
    tiers = Counter(c.tier for c in cands)
    log(f"rules: S={tiers.get('S', 0)} N={tiers.get('N', 0)} H={tiers.get('H', 0)} errors={errors}")
