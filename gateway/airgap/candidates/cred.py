"""Credential generators G1-G6, G9 and G12 (spec 7.1).

Generators propose, they do not judge. Every regex is linear: runs start behind a negative lookbehind of
their own character class and use possessive quantifiers, so a long run is consumed once.
All token-format regexes are written by hand from the public format descriptions of the vendors.
"""
from __future__ import annotations

import re
from functools import lru_cache

from ..model import Candidate, FileInfo, Token
from ..util import entropy, log
from . import TokIndex, Watch, char_kinds, looks_random, looks_random_raw

_C = "credential"
_T = "token"


def _cand(fi: FileInfo, s: int, e: int, kind: str, gen: str, ident: str = "", role: str = "",
          group: str = "", key_path: str = "") -> Candidate:
    return Candidate(fi.rel, s, e, fi.text[s:e], kind, {gen}, role, identifier=ident, key_path=key_path,
                     group=group)


# ================================================================================ identifier semantics

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+|[^\x00-\x7f]+")
_STRONG_SUB = ("password", "passwd", "passwort", "passphrase", "passcode", "secret", "token", "credential",
               "apikey", "privatekey", "accesskey", "secretkey", "kennwort", "contrase", "senha", "wachtwoord",
               "пароль", "密码")
_STRONG_WORDS = frozenset({"pw", "pwd", "pass", "passw", "pword", "pswd", "psw", "creds", "cred", "mdp"})
_WEAK_WORDS = frozenset({"key", "keys", "auth", "authn", "authz", "salt", "nonce", "sig", "sigs", "signature",
                         "signing", "cookie", "cookies", "session", "sessid", "sid", "bearer", "otp", "totp",
                         "hotp", "pin", "pincode", "jwt", "psk", "hmac", "mfa", "seed", "license", "licence",
                         "authorization", "dsn"})


@lru_cache(maxsize=65536)
def credential_stem(identifier: str) -> int:
    """2 = strong credential stem (pass, secret, token, ...), 1 = weak (key, auth, salt, ...), 0 = none."""
    if not identifier:
        return 0
    words = [w.lower() for w in _WORDS.findall(identifier)]
    if not words:
        return 0
    joined = "".join(words)
    if any(s in joined for s in _STRONG_SUB):
        return 2
    for w in words:
        if w in _STRONG_WORDS or w.startswith("passw") or (w.endswith("pass") and len(w) <= 10) \
                or w.endswith("pwd"):
            return 2
    for w in words:
        if w in _WEAK_WORDS or (w.endswith("key") and len(w) <= 12) or \
                (w.startswith("auth") and not w.startswith("author")):
            return 1
    return 0


# ================================================================================ G2: known token formats

_B = r"(?<![A-Za-z0-9_])"             # left boundary
_E = r"(?![A-Za-z0-9_])"              # right boundary
_BD = r"(?<![A-Za-z0-9_\-])"
_ED = r"(?![A-Za-z0-9_\-])"


def _mixed(v: str) -> bool:
    return char_kinds(v) >= 2 and any(c.isdigit() for c in v) or char_kinds(v) >= 3


def _payload_random(v: str) -> bool:
    return len(v) >= 12 and _mixed(v) and entropy(v) >= 3.0


def _jwt_shape(v: str) -> bool:
    parts = v.split(".")
    if len(v) < 40 or len(parts) < 3:
        return False
    return sum(1 for p in parts if char_kinds(p) >= 2 and len(p) >= 10) >= 2 and \
        sum(1 for p in parts if any(c.isdigit() for c in p) or char_kinds(p) >= 3) >= 1


def _versioned_shape(v: str) -> bool:
    return _payload_random(v.rsplit(".", 1)[-1] if v.count(".") >= 2 else v)


# (name, compiled regex, value group (0 = whole match), substring hints (any must be present), check)
_G2_SPECS = [
    ("aws_access_key", _B + r"(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|APKA|AGPA|ABIA|ACCA)[A-Z0-9]{16}" + _E,
     0, ("AKIA", "ASIA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "APKA", "AGPA", "ABIA", "ACCA"), None),
    ("github", _B + r"gh[pousr]_[A-Za-z0-9]{30,255}+" + _E, 0, ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), None),
    ("github_pat", _B + r"github_pat_[A-Za-z0-9_]{22,255}+", 0, ("github_pat_",), None),
    ("gitlab", _BD + r"gl(?:pat|dt|rt|ptt|ft|cbt|imt|oas|soat|agent|ffct|wt)-[A-Za-z0-9_\-]{20,}+", 0,
     ("glpat-", "gldt-", "glrt-", "glptt-", "glft-", "glcbt-", "glimt-", "gloas-", "glsoat-", "glagent-",
      "glffct-", "glwt-"), None),
    ("slack", _BD + r"xox[abposre]-[A-Za-z0-9\-]{10,}+", 0, ("xox",), None),
    ("slack_webhook", r"hooks\.slack\.com/(?:services|workflows|triggers)/(?P<v>[A-Za-z0-9_/\-]{20,}+)", "v",
     ("hooks.slack.com",), None),
    ("stripe", _B + r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}+" + _E, 0, ("_live_", "_test_"), None),
    ("stripe_whsec", _B + r"whsec_[A-Za-z0-9+/=]{20,}+", 0, ("whsec_",), None),
    ("google_api", _BD + r"AIza[0-9A-Za-z_\-]{35}" + _ED, 0, ("AIza",), None),
    ("google_oauth", _BD + r"GOCSPX-[A-Za-z0-9_\-]{20,}+", 0, ("GOCSPX-",), None),
    ("google_access", _BD + r"ya29\.[0-9A-Za-z_\-]{20,}+", 0, ("ya29.",), None),
    ("google_refresh", r"(?<![\w/])1//0[0-9A-Za-z_\-]{30,}+", 0, ("1//0",), None),
    ("sendgrid", _BD + r"SG\.[A-Za-z0-9_\-]{16,32}+\.[A-Za-z0-9_\-]{30,50}+" + _ED, 0, ("SG.",), None),
    ("twilio", _B + r"(?:SK|AC)[0-9a-fA-F]{32}" + _E, 0, ("SK", "AC"), None),
    ("npm", _B + r"npm_[A-Za-z0-9]{36}" + _E, 0, ("npm_",), None),
    ("pypi", _BD + r"pypi-[A-Za-z0-9_\-]{40,}+", 0, ("pypi-",), None),
    ("jwt", _BD + r"eyJ[A-Za-z0-9_\-]{8,}+\.(?:eyJ|[A-Za-z0-9_\-]{8})[A-Za-z0-9_\-]*+(?:\.[A-Za-z0-9_\-]*+)?+",
     0, ("eyJ",), None),
    ("jwt_shape", r"(?<![A-Za-z0-9_\-.])[A-Za-z0-9_\-]{10,}+\.[A-Za-z0-9_\-]{10,}+\.[A-Za-z0-9_\-]{10,}+"
     r"(?![A-Za-z0-9_\-.])", 0, (), _jwt_shape),
    ("paseto", _BD + r"v[1-4]\.(?:local|public)\.[A-Za-z0-9_\-]{20,}+(?:\.[A-Za-z0-9_\-]++)?", 0,
     (".local.", ".public."), None),
    ("paserk", _BD + r"k[1-4]\.(?:local-wrap|secret-wrap|local-pw|secret-pw|local|public|secret|lid|pid|sid|"
     r"seal)\.[A-Za-z0-9_\-]{10,}+", 0, ("k1.", "k2.", "k3.", "k4."), None),
    ("versioned_shape", r"(?<![A-Za-z0-9_\-.])[a-z]{1,3}[0-9]\.[a-z][a-z\-]{1,15}+\.[A-Za-z0-9_\-]{20,}+"
     r"(?:\.[A-Za-z0-9_\-]++)?(?![A-Za-z0-9_\-.])", 0, (), _versioned_shape),
    ("azure_sas", r"[?&;]sig=(?P<v>[A-Za-z0-9%+/=]{16,}+)", "v", ("sig=",), None),
    ("azure_key", r"(?i:AccountKey|SharedAccessKey|PrimaryKey|SecondaryKey)=(?P<v>[A-Za-z0-9+/]{20,}+=*+)", "v",
     ("Key=", "key="), None),
    ("openai", _BD + r"sk-(?:ant-[a-z0-9]{2,8}+-|proj-|svcacct-|admin-|or-v1-)?[A-Za-z0-9_\-]{20,}+", 0,
     ("sk-",), None),
    ("huggingface", _B + r"hf_[A-Za-z0-9]{30,}+", 0, ("hf_",), None),
    ("digitalocean", _B + r"do[por]_v1_[a-f0-9]{64}" + _E, 0, ("_v1_",), None),
    ("telegram", r"(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_\-]{30,}+", 0, (":AA",), None),
    ("discord_webhook", r"discord(?:app)?\.com/api/webhooks/[0-9]+/(?P<v>[A-Za-z0-9_\-]{30,}+)", "v",
     ("/api/webhooks/",), None),
    ("mailgun", _B + r"key-[0-9a-f]{32}" + _E, 0, ("key-",), None),
    ("shopify", _B + r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}" + _E, 0, ("shp",), None),
    ("atlassian", _B + r"ATATT3[A-Za-z0-9_\-=]{50,}+", 0, ("ATATT3",), None),
    ("grafana", _B + r"gl(?:sa|c)_[A-Za-z0-9_+/=]{30,}+", 0, ("glsa_", "glc_"), None),
    ("facebook", _B + r"EAA[A-Za-z0-9]{50,}+", 0, ("EAA",), None),
    ("app_token", r"(?<![0-9])[0-9]{12,20}\|[A-Za-z0-9_.\-]{16,}+", 0, ("|",), None),
    ("square", _BD + r"sq0(?:atp|csp)-[A-Za-z0-9_\-]{22,}+", 0, ("sq0",), None),
    ("dropbox", _BD + r"sl\.[A-Za-z0-9_\-]{100,}+", 0, ("sl.",), None),
    ("postman", _B + r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}" + _E, 0, ("PMAK-",), None),
    ("doppler", _BD + r"dp\.(?:st|ct|sa|scim|audit|pt)\.[A-Za-z0-9_\-]{30,}+", 0, ("dp.",), None),
    ("vault", _BD + r"hv[sbr]\.[A-Za-z0-9_\-]{20,}+", 0, ("hvs.", "hvb.", "hvr."), None),
    ("pulumi", _B + r"pul-[a-f0-9]{40}" + _E, 0, ("pul-",), None),
    ("linear", _B + r"lin_api_[A-Za-z0-9]{40}" + _E, 0, ("lin_api_",), None),
    ("notion", _B + r"(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,}+)" + _E, 0, ("secret_", "ntn_"), None),
    ("age_secret", _B + r"AGE-SECRET-KEY-1[0-9A-Z]{58}" + _E, 0, ("AGE-SECRET-KEY-",), None),
    # shape variants with an altered vendor prefix
    ("prefixed_env", _BD + r"[A-Za-z]{2,10}[_\-](?:live|test|prod|sandbox|pat|api|key|token|secret)[_\-]"
     r"[A-Za-z0-9]{16,}+" + _ED, 0, (), _versioned_shape),
    ("prefixed_short", _BD + r"[a-z]{2,5}_[A-Za-z0-9]{30,}+" + _ED, 0, ("_",), _versioned_shape),
]
_G2 = [(n, re.compile(rx), g, h, chk) for n, rx, g, h, chk in _G2_SPECS]


def _g2_spans(text: str, lo: int = 0, hi: int | None = None, w: Watch | None = None):
    """Yield (start, end) of known token formats in text[lo:hi]."""
    hi = len(text) if hi is None else hi
    whole = lo == 0 and hi == len(text)
    for _name, rx, grp, hints, chk in _G2:
        if hints:
            if whole:
                if not any(h in text for h in hints):
                    continue
            elif not any(text.find(h, lo, hi) >= 0 for h in hints):
                continue
        for m in rx.finditer(text, lo, hi):
            if w is not None and not w.ok():
                return
            s, e = m.span(grp)
            if chk is not None and not chk(text[s:e]):
                continue
            yield s, e


def _g2(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    for s, e in _g2_spans(fi.text, w=w):
        out.append(_cand(fi, s, e, _T, "G2"))


# ================================================================================ G3: keyword assignments

_ASSIGN = re.compile(r"""(?<![\w$.\-@])(?P<kq>["'`]?)(?P<key>[A-Za-z_$@][\w$.\-]{0,80}+)(?P=kq)\]?[ \t]*+"""
                     r"""(?P<op>:=|=>|===|==|=|:|,)[ \t]*+""")
_QVAL = {q: re.compile(q + r"((?:[^" + q + r"\\\r\n]|\\.)*+)" + q) for q in ('"', "'", "`")}
_UNQ = re.compile(r"""[^\s,;&|)\]}<>"'`]++""")
_IDENT_VALUE = re.compile(r"[A-Za-z_$][\w$]*+(?:\.[A-Za-z_$][\w$]*+)*+(?:\(|\[)?")
_CODE_WORDS = frozenset({"true", "false", "null", "none", "nil", "undefined", "self", "this", "new", "await",
                         "return", "function", "lambda", "string", "str", "int", "bool", "bytes"})
_AUTH_HDR = re.compile(r"""(?i)(?<![\w-])(?:proxy-)?authorization["']?[ \t]*[:=,][ \t]*["']?(?:(?P<scheme>"""
                       r"""[A-Za-z][\w\-]{1,20}+)[ \t]++)?(?P<v>[^\s"',;]{4,}+)""")
_SCHEME_VAL = re.compile(r"""(?<![\w-])(?P<scheme>Bearer|Basic|Token|bearer|token|Digest|ApiKey|SSWS)[ \t]++"""
                         r"""(?P<v>[A-Za-z0-9._~+/=\-]{8,}+)""")
_COOKIE = re.compile(r"(?im)^[ \t]*(?:set-)?cookie[ \t]*:[ \t]*(?P<rest>[^\r\n]+)")
_COOKIE_PAIR = re.compile(r"(?P<k>[^=;\s]{1,80})=(?P<v>[^;\r\n]*)")
_COOKIE_ATTRS = frozenset({"path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority",
                           "version", "comment"})
_CLI = re.compile(r"""(?<![\w\-])(?P<dash>--?)(?P<flag>[A-Za-z][\w.\-]{1,60}+)(?:=|[ \t]++)""")
_CLI_P = re.compile(r"""(?<![\w\-])-p(?:[ \t]++)?(?P<v>[^\s"'\-][^\s"']*+)""")
# Windows-style switches ``tool.exe /user:alice /password:<v>`` and PowerShell ``ConvertTo-SecureString '<v>'``:
# the plain-text argument of the SecureString conversion is a password by construction
_SLASH_SWITCH = re.compile(r"""(?<![\w/:.\-])/(?P<flag>[A-Za-z][\w\-]{1,40}+):(?P<v>[^\s"'/:]{1,256}+)""")
# (PowerShell takes named switches in any order: ``-AsPlainText -Force '<v>'`` is the same call)
_SECURE_STRING = re.compile(r"""(?i)ConvertTo-SecureString[ \t]++(?:-(?:AsPlainText|Force)[ \t]++)*+"""
                            r"""(?:-String[ \t]++)?(?P<q>['"])"""
                            r"""(?P<v>[^'"\r\n]{1,256}+)(?P=q)""")
_CLI_P_CTX = re.compile(r"(?:(?<![\w-])-u|--user|mysql|mysqldump|mysqladmin|sshpass|mariadb|-U)", re.I)
_XML_EL = re.compile(r"<(?P<tag>[\w:.\-]{2,60}+)(?:[ \t][^<>\r\n]*+)?>(?P<v>[^<>\r\n]{4,512}+)</(?P=tag)>")
_KEY_VALUE_ATTR = re.compile(r"""(?i)\bkey[ \t]*=[ \t]*"(?P<k>[^"\r\n]{1,80})"[ \t]+value[ \t]*=[ \t]*"""
                             r""""(?P<v>[^"\r\n]{4,})\"""")
_PREFIX_CHARS = frozenset("rbufRBUF@$")
_AUTH_SCHEMES = frozenset({"bearer", "basic", "token", "digest", "negotiate", "apikey", "ssws", "hmac", "ntlm"})
# (MySQL also names the auth plugin: IDENTIFIED WITH plugin BY 'pw' / AS 'stored hash', which logs in as well;
# SET PASSWORD [FOR user] = 'pw' or = PASSWORD('pw'); N'...' is SQL Server's Unicode string literal)
_SQL_PW = re.compile(r"""(?i)(?<![\w])(?:identified[ \t]++by|with[ \t]++(?:encrypted[ \t]++)?password(?:[ \t]*+=(?=[ \t]*+N['"]))?|"""
                     r"""identified[ \t]++with[ \t]++['"`]?[\w\-]{1,64}+['"`]?[ \t]++(?:by|as)|"""
                     r"""set[ \t]++password[ \t]++(?:for[ \t]++[^=;\r\n]{1,128}+)?=[ \t]*+"""
                     r"""(?:(?:old_)?password[ \t]*+\([ \t]*+)?(?=N?['"])|"""
                     r"""password[ \t]++(?=['"]))[ \t]*+N?(?:(?P<qq>['"])(?P<q>[^'"\r\n]{1,256}+)(?P=qq)|"""
                     r"""(?P<v>[^\s;'"]++))""")
# key=value pairs embedded in literals, config values, comments and prose (query strings, cookies, k=v lines)
_KV_PAIR = re.compile(r"""(?<![\w.\-%$])(?P<k>[A-Za-z_][\w.\-]{0,60}+)[ \t]*+=[ \t]*+(?P<v>[^;&\s"'`,)\]}<>(\[{]{4,}+)""")
_KV_TIGHT = re.compile(r"""(?<![\w.\-%$:/])(?P<k>[A-Za-z_][\w.\-]{0,60}+):(?P<v>[^\s:/;'"`,)\]}<>{(\[]{8,}+)""")
# the same query pairs percent-encoded once more (``k%3Dv%26k2%3Dv2``: an OAuth 1.0 signature base string, a query
# nested in a redirect parameter): '=' is %3D and '&' is %26. Only values made of unreserved characters (RFC 3986),
# ended by an encoded or plain '&' or by a character that cannot be part of the query, so the source span is the value.
_KV_PCT = re.compile(r"""(?:(?<=%26)|(?<=%3[Ff])|(?<![\w.\-%$]))(?P<k>[A-Za-z_][\w.\-]{0,60}+)%3[Dd]"""
                     r"""(?P<v>[A-Za-z0-9._~\-]{4,256}+)(?=%26|&|[^A-Za-z0-9._~%\-]|$)""")
_QARRAY = re.compile(r"""\[[ \t]*+((?:"[^"\\\r\n]{4,256}+"[ \t]*+,[ \t]*+){0,15}+"[^"\\\r\n]{4,256}+")[ \t]*+\]""")
_QELEM = re.compile(r'"([^"]*)"')
_KV_COLON = re.compile(r"""[ \t]*+(?P<k>[A-Za-z_][\w.\-]{0,60}+)[ \t]*+:[ \t]++(?P<v>[^\s;'"`,]{4,}+)[ \t]*+$""")


def _value_at(text: str, p: int, hi: int) -> tuple[int, int, bool] | None:
    """Value starting at p: (start, end, quoted). Quoted values exclude their quotes."""
    if p >= hi:
        return None
    c = text[p]
    if c in _PREFIX_CHARS and p + 1 < hi and text[p + 1] in "\"'":
        p += 1
        c = text[p]
    if c in _QVAL:
        if text.startswith(c * 3, p):
            return None                          # triple-quoted: left to the lexer
        m = _QVAL[c].match(text, p, hi)
        if not m:
            return None
        return m.start(1), m.end(1), True
    m = _UNQ.match(text, p, hi)
    if not m:
        return None
    return m.start(), m.end(), False


def _bare_word_value(text: str, s: int, e: int, key: str, op: str) -> bool:
    """A bare word under a strong credential key that is no variable: it occurs nowhere else in the file,
    is no member access, no constant-style name and no keyword."""
    if op not in ("=", ":", ":=") or credential_stem(key) < 2 or e - s < 6:
        return False
    v = text[s:e]
    if "." in v or v.isupper() or v.lower() in _CODE_WORDS or not v.isalnum():
        return False
    return text.count(v) == 1


def _g3_text(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    text = fi.text
    code = fi.fmt == "code"
    n = len(text)
    for m in _ASSIGN.finditer(text):
        if not w.ok():
            return
        key = m.group("key")
        if not credential_stem(key):
            continue
        op = m.group("op")
        if op == "," and not m.group("kq"):
            continue
        p = m.end()
        if op == ":" and p < n and text[p] == ":":
            continue
        le = text.find("\n", p)
        if op == ":" and p < n and text[p] == "[":
            # "tokens":["...","..."] in JSON text no lexer parsed (a JSON body folded over the lines of a YAML
            # string, JSON in a comment or a doc): every string element is a value of the credential key
            am = _QARRAY.match(text, p, n if le < 0 else le)
            if am:
                for em in _QELEM.finditer(text, am.start(1), am.end(1)):
                    out.append(_cand(fi, em.start(1), em.end(1), _C, "G3", ident=key))
                continue
        v = _value_at(text, p, n if le < 0 else le)
        if v is None:
            continue
        s, e, quoted = v
        ks = m.start("key")
        if not quoted and op == ":" and s == p and e - s > 4 and text[s] in "-=?+" and text[max(0, ks - 2):ks] == "${":
            s += 1                                 # ${NAME:-fallback}: the operator sign is not part of the value
        if not quoted:
            tok = idx.at(s)
            in_text = tok is not None and (tok.role in ("comment", "prose", "string_literal") or (
                tok.role == "config_value" and (tok.start, tok.end) != (s, e)))
            if (code and not in_text) or op in (",", "==", "==="):
                im = _IDENT_VALUE.fullmatch(text, s, min(e + 1, n))
                if im is not None or _IDENT_VALUE.fullmatch(text, s, e) is not None:
                    if im is None and _bare_word_value(text, s, e, key, op):
                        out.append(_cand(fi, s, e, _C, "G3", ident=key, role="identifier"))
                    continue
            if text[s:e].lower() in _CODE_WORDS:
                continue
            if text[s:e].lower() in _AUTH_SCHEMES and text[e:e + 1] in (" ", "\t"):
                continue                           # "Authorization: Bearer <v>" is handled below
        if e - s >= 4:
            out.append(_cand(fi, s, e, _C, "G3", ident=key))
    for m in _AUTH_HDR.finditer(text):
        if not w.ok():
            return
        s, e = m.span("v")
        out.append(_cand(fi, s, e, _C, "G3", ident="authorization"))
    for m in _SCHEME_VAL.finditer(text):
        if not w.ok():
            return
        v = m.group("v")
        scheme = m.group("scheme").lower()
        if scheme == "basic":
            if not (len(v.rstrip("=")) % 4 != 1 and (any(c.isdigit() for c in v) or "=" in v or char_kinds(v) >= 2)):
                continue
        elif not (any(c.isdigit() for c in v) or char_kinds(v) >= 3):
            continue
        out.append(_cand(fi, m.start("v"), m.end("v"), _T if scheme != "basic" else _C, "G3", ident=scheme))
    if "ookie" in text:
        for m in _COOKIE.finditer(text):
            base = m.start("rest")
            for pm in _COOKIE_PAIR.finditer(m.group("rest")):
                k = pm.group("k")
                if k.lower() in _COOKIE_ATTRS:
                    continue
                s, e = base + pm.start("v"), base + pm.end("v")
                while e > s and text[e - 1] in " \t":
                    e -= 1
                if e - s >= 4:
                    out.append(_cand(fi, s, e, _C, "G3", ident=k))
    _g3_cli(fi, out, w)
    if "</" in text:
        for m in _XML_EL.finditer(text):
            if not w.ok():
                return
            if credential_stem(m.group("tag")):
                s, e = m.span("v")
                while s < e and text[s] in " \t":
                    s += 1
                while e > s and text[e - 1] in " \t":
                    e -= 1
                if e - s >= 4:
                    out.append(_cand(fi, s, e, _C, "G3", ident=m.group("tag")))
    if "value" in text:
        for m in _KEY_VALUE_ATTR.finditer(text):
            if credential_stem(m.group("k")):
                s, e = m.span("v")
                out.append(_cand(fi, s, e, _C, "G3", ident=m.group("k")))
    low_hint = "dentified" in text or "IDENTIFIED" in text or "assword" in text or "ASSWORD" in text
    if low_hint:
        for m in _SQL_PW.finditer(text):
            if not w.ok():
                return
            g = "q" if m.group("q") is not None else "v"
            s, e = m.span(g)
            if e - s >= 4:
                out.append(_cand(fi, s, e, _C, "G3", ident="password"))


def _g3_cli(fi: FileInfo, out: list, w: Watch) -> None:
    text = fi.text
    n = len(text)
    if ":" in text and "/" in text:
        for m in _SLASH_SWITCH.finditer(text):
            if not w.ok():
                return
            if credential_stem(m.group("flag")):
                s, e = m.span("v")
                if e - s >= 4:
                    out.append(_cand(fi, s, e, _C, "G3", ident=m.group("flag"), role="cli_arg"))
    if "ecureString" in text or "ECURESTRING" in text:
        for m in _SECURE_STRING.finditer(text):
            s, e = m.span("v")
            out.append(_cand(fi, s, e, _C, "G3", ident="password", role="cli_arg"))
    if "-" not in text:
        return
    for m in _CLI.finditer(text):
        if not w.ok():
            return
        flag = m.group("flag")
        if m.group("dash") == "-" and len(flag) < 4:
            continue
        if not credential_stem(flag):
            continue
        p = m.end()
        le = text.find("\n", p)
        v = _value_at(text, p, n if le < 0 else le)
        if v is None:
            continue
        s, e, _q = v
        if e - s >= 4 and text[s] != "-":
            out.append(_cand(fi, s, e, _C, "G3", ident=flag.lstrip("D"), role="cli_arg"))
    for m in _CLI_P.finditer(text):
        if not w.ok():
            return
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line = text[ls: n if le < 0 else le]
        if not _CLI_P_CTX.search(line):
            continue
        s, e = m.span("v")
        if e - s >= 4:
            out.append(_cand(fi, s, e, _C, "G3", ident="password", role="cli_arg"))


def _g3_tokens(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    """G3 on lexer tokens whose identifier / key path carries a credential stem (merged with G1)."""
    for t in idx.toks:
        if not w.ok():
            return
        if t.role not in ("string_literal", "config_value") or t.end - t.start < 4:
            continue
        ident = t.identifier or (t.key_path.rsplit(".", 1)[-1] if t.key_path else "")
        if ident and credential_stem(ident):
            out.append(Candidate(fi.rel, t.start, t.end, "", _C, {"G3"}, "", identifier=t.identifier))


# ================================================================================ G1: lexer literals

_WS_WORD = re.compile(r"\S++")
_EDGE_PUNCT = "\"'`,;:.()[]{}<>"


def _strip_word(text: str, s: int, e: int) -> tuple[int, int]:
    while s < e and text[s] in _EDGE_PUNCT:
        s += 1
    while e > s and text[e - 1] in _EDGE_PUNCT:
        e -= 1
    return s, e


def _pairs(fi: FileInfo, lo: int, hi: int, out: list, code_gap: bool) -> None:
    """``k=v`` and unspaced ``k:v`` pairs in text[lo:hi]; in code outside literals only random values."""
    text = fi.text
    if text.find("=", lo, hi) >= 0:
        for m in _KV_PAIR.finditer(text, lo, hi):
            s, e = m.span("v")
            if (s, e) == (lo, hi):
                continue
            if code_gap and not looks_random_raw(text[s:e], True):
                continue
            out.append(_cand(fi, s, e, "generic", "G1", ident=m.group("k")))
    if text.find(":", lo, hi) >= 0:
        for m in _KV_TIGHT.finditer(text, lo, hi):
            s, e = m.span("v")
            v = text[s:e]
            if code_gap and not (len(v) >= 16 and any(c.isdigit() for c in v) and char_kinds(v) >= 3):
                continue
            if not code_gap and not (_valueish(v) or credential_stem(m.group("k"))):
                continue
            out.append(_cand(fi, s, e, "generic", "G1", ident=m.group("k")))
    if not code_gap and text.find("%3", lo, hi) >= 0:
        for m in _KV_PCT.finditer(text, lo, hi):
            s, e = m.span("v")
            out.append(_cand(fi, s, e, "generic", "G1", ident=m.group("k")))


def _g1_gaps(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    """Pairs in text that no lexer token covers (YAML list items, perl qw lists, odd formats)."""
    code = fi.fmt == "code"
    for lo, hi in idx.gaps(0, len(fi.text)):
        if not w.ok():
            return
        if hi - lo >= 6:
            _pairs(fi, lo, hi, out, code)


def _g1_embedded(fi: FileInfo, t: Token, out: list) -> None:
    """Values of key=value pairs inside one token, and a whole ``Key: value`` comment / prose token."""
    text = fi.text
    _pairs(fi, t.start, t.end, out, False)
    if t.role in ("comment", "prose"):
        m = _KV_COLON.match(text, t.start, t.end)
        if m and "://" not in m.group("v"):
            s, e = m.span("v")
            out.append(_cand(fi, s, e, "generic", "G1", ident=m.group("k")))


def _g1(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    text = fi.text
    for t in idx.toks:
        if not w.ok():
            return
        if t.end - t.start < 4:
            continue
        _g1_embedded(fi, t, out)
        if t.role not in ("string_literal", "config_value"):
            continue
        val = text[t.start:t.end]
        gens = {"G1"}
        has_ws = " " in val or "\t" in val
        if not has_ws and looks_random(val, quoted=True):
            gens.add("G5")
        out.append(Candidate(fi.rel, t.start, t.end, val, "generic", gens, t.role, identifier=t.identifier,
                             key_path=t.key_path, group=t.group))
        if has_ws:
            _g5_words(fi, t.start, t.end, out)


def _valueish(v: str) -> bool:
    """A word that is shaped like a value rather than a natural-language word."""
    if looks_random(v, quoted=True):
        return True
    return len(v) >= 8 and any(c.isdigit() for c in v) and any(c.isalpha() for c in v)


def _g5_words(fi: FileInfo, lo: int, hi: int, out: list) -> None:
    text = fi.text
    for m in _WS_WORD.finditer(text, lo, hi):
        s, e = _strip_word(text, m.start(), m.end())
        if e - s >= 6 and (s, e) != (lo, hi) and _valueish(text[s:e]):
            out.append(_cand(fi, s, e, "generic", "G5"))


# ================================================================================ G4: URL credentials

_URL_CRED = re.compile(r"""://(?P<user>[^\s:/?#@'"`<>\\]{0,256}+):(?P<pw>[^\s/?#'"`<>\\]{1,256})"""
                       r"""@(?=[A-Za-z0-9\[_])""")
# the host is a format placeholder: ``nats://user:pw@%s:%d``, ``redis://:pw@{host}``, ``amqp://u:pw@${HOST}``
_URL_CRED_PH = re.compile(r"""://(?P<user>[^\s:/?#@'"`<>\\{}%$]{0,256}+):(?P<pw>[^\s/?#'"`<>\\{}%$@]{1,256}+)"""
                          r"""@(?=%[-+0-9.]*[a-zA-Z]|\{[\w.:]*\}|\$\{?[A-Za-z_])""")
_URL_TOKEN_USER = re.compile(r"""://(?P<tok>[A-Za-z0-9_\-.~%]{16,256}+)@(?=[A-Za-z0-9\[])""")
_SCHEME_BEFORE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,30}$")
_DSN = re.compile(r"""(?<![\w.\-])(?P<user>[\w.\-]{1,64}+):(?P<pw>[^\s@'"`/]{1,128}+)@(?:tcp|unix|udp)\(""")
_CURL_U = re.compile(r"""(?<![\w\-])(?:-u|--user|--proxy-user)(?:[ \t]++|=)["']?(?P<user>[^\s:'"]{1,128}+):"""
                     r"""(?P<pw>[^\s'"]{1,256}+)""")
# curl's other spellings of the same pairs: -U is --proxy-user, short options take their argument attached
# (-uNAME:PW), and --cert / -E / --proxy-cert take CERTFILE:PASSWORD (the file part names a file: it has a dot
# or a slash, which also keeps grep -E 'a:b' and Windows drive letters out)
_CURL_U2 = re.compile(r"""(?<![\w\-])(?:-[uU](?=[^\s\-])|-U[ \t]++)["']?(?P<user>[^\s:'"]{1,128}+):"""
                      r"""(?P<pw>[^\s'"]{1,256}+)""")
_CURL_CERT = re.compile(r"""(?<![\w\-])(?:-E|--cert|--proxy-cert)(?:[ \t]++|=)["']?(?P<f>[^\s:'"]{1,200}+)"""
                        r""":(?P<pw>[^\s'"]{1,256}+)""")
_XML_ENT_TAIL = re.compile(r"&(?:quot|apos|#34|#39);?\Z")
# libcurl's own option names for a password or a bearer token, as passed to curl_easy_setopt / curl_setopt
# (C, PHP: CURLOPT_X) or pycurl (pycurl.X, c.setopt(c.X, ...)) with a literal: the literal is the password.
# (USERPWD's NAME:PASSWORD pair stays with the other generators: measured, its pairs cost more sample accounts
# than they saved.)
_CURLOPT = re.compile(r"""(?:(?<![\w])CURLOPT_|(?<![\w])pycurl\.|\.setopt\([ \t]*+\w{1,40}+\.)"""
                      r"""(?P<opt>PROXYPASSWORD|PASSWORD|KEYPASSWD|SSLKEYPASSWD|SSLCERTPASSWD|"""
                      r"""PROXY_KEYPASSWD|PROXY_SSLKEYPASSWD|PROXY_SSLCERTPASSWD|TLSAUTH_PASSWORD|"""
                      r"""PROXY_TLSAUTH_PASSWORD|XOAUTH2_BEARER)(?![\w])[ \t]*+(?:,|=>)[ \t]*+[LNu]?"""
                      r"""(?P<q>["'])(?P<v>(?:[^"'\\\r\n]|\\.){1,512}+)(?P=q)""")
_NETRC = re.compile(r"""(?<![\w\-])(?:password|passwd)[ \t]++(?P<pw>[^\s'"]++)""")
_PGPASS = re.compile(r"""(?m)^(?P<h>[^:\s#]{1,253}+):(?P<p>[0-9]{1,5}+|\*):(?P<d>[^:\s]{1,128}+):"""
                     r"""(?P<u>[^:\s]{1,128}+):(?P<pw>[^\s]{1,256}+)[ \t]*$""")
_CURL_CMD = re.compile(r"(?i)\bcurl(?:\.exe)?\b")
_LINE_CONT = ("\\", "`", "^")


def _curl_command(text: str, pos: int) -> bool:
    """-u / --user NAME:PASSWORD is curl's credential flag. Other tools reuse the flag for other pairs
    (docker run -u 1000:1000 is uid:gid, kubectl --user=system:node is a user name), so the pair counts only
    when the command it belongs to is curl: this line, or the lines it continues (trailing \\, ` or ^)."""
    ls = text.rfind("\n", 0, pos) + 1
    le = text.find("\n", pos)
    if _CURL_CMD.search(text, ls, len(text) if le < 0 else le):
        return True
    for _ in range(12):
        if ls == 0:
            return False
        pe = ls - 1
        ps = text.rfind("\n", 0, pe) + 1
        prev = text[ps:pe].rstrip()
        if not prev.endswith(_LINE_CONT):
            return False
        if _CURL_CMD.search(prev):
            return True
        ls = ps
    return False


def _after_pipe(text: str, pos: int) -> bool:
    """The flag follows curl on its line, but behind a pipe or a command separator: it belongs to the next
    command (curl ... | grep -E 'a.b:c')."""
    ls = text.rfind("\n", 0, pos) + 1
    seg = text[ls:pos]
    m = None
    for m in _CURL_CMD.finditer(seg):
        pass
    return m is not None and any(x in re.sub(r"&#?\w{1,8};", "", seg[m.end():]) for x in ("|", ";", "&&"))


def _g4(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    text = fi.text
    if "://" in text:
        for m in _URL_CRED.finditer(text):
            if not w.ok():
                return
            if not _SCHEME_BEFORE.search(text, max(0, m.start() - 31), m.start()):
                continue
            s, e = m.span("pw")
            out.append(_cand(fi, s, e, "url_cred", "G4", ident="url_password", role="url_part"))
        if "@%" in text or "@{" in text or "@$" in text:
            for m in _URL_CRED_PH.finditer(text):
                if not _SCHEME_BEFORE.search(text, max(0, m.start() - 31), m.start()):
                    continue
                s, e = m.span("pw")
                out.append(_cand(fi, s, e, "url_cred", "G4", ident="url_password", role="url_part"))
        for m in _URL_TOKEN_USER.finditer(text):
            tok = m.group("tok")
            if any(c.isdigit() for c in tok) and char_kinds(tok) >= 2 and len(tok) >= 16:
                s, e = m.span("tok")
                out.append(_cand(fi, s, e, "url_cred", "G4", ident="url_user_token", role="url_part"))
    if "@" in text:
        for m in _DSN.finditer(text):
            s, e = m.span("pw")
            out.append(_cand(fi, s, e, "url_cred", "G4", ident="dsn_password", role="url_part"))
    if "-u" in text or "--user" in text or "--proxy-user" in text:
        for m in _CURL_U.finditer(text):
            s, e = m.span("pw")
            tail = _XML_ENT_TAIL.search(text, s, e)
            e -= len(tail.group()) if tail else 0
            if e - s >= 1 and _curl_command(text, m.start()):
                out.append(_cand(fi, s, e, "url_cred", "G4", ident="password", role="cli_arg"))
    if "-u" in text or "-U" in text or "-E" in text or "-cert" in text:
        for rx in (_CURL_U2, _CURL_CERT):
            for m in rx.finditer(text):
                if not w.ok():
                    return
                s, e = m.span("pw")
                tail = _XML_ENT_TAIL.search(text, s, e)
                e -= len(tail.group()) if tail else 0
                if rx is _CURL_CERT and not ("." in m.group("f") or "/" in m.group("f")):
                    continue
                if e - s >= 1 and _curl_command(text, m.start()) and not _after_pipe(text, m.start()):
                    out.append(_cand(fi, s, e, "url_cred", "G4", ident="password", role="cli_arg"))
    if "CURLOPT_" in text or "setopt" in text or "pycurl." in text:
        for m in _CURLOPT.finditer(text):
            if not w.ok():
                return
            s, e = m.span("v")
            out.append(_cand(fi, s, e, "url_cred", "G4", ident="password"))
    netrc = "netrc" in fi.rel.lower()
    if netrc or "machine " in text:
        for m in _NETRC.finditer(text):
            if not netrc:
                ls = text.rfind("\n", 0, m.start()) + 1
                le = text.find("\n", m.end())
                line = text[ls:len(text) if le < 0 else le]
                if "machine" not in line and "login" not in line:
                    continue
            s, e = m.span("pw")
            out.append(_cand(fi, s, e, _C, "G4", ident="password"))
    if ":" in text:
        for m in _PGPASS.finditer(text):
            if not w.ok():
                return
            s, e = m.span("pw")
            out.append(_cand(fi, s, e, _C, "G4", ident="pgpass_password"))


# ================================================================================ G5: context-free shape

_RUN = re.compile(r"(?<![A-Za-z0-9+/=_\-.~])[A-Za-z0-9+/=_\-.~]{12,}+")
_WINDOW = 65536
_WINDOW_CAP = 48
_FILE_CAP = 20000


_RUN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-.~")


def _windows(text: str) -> list[tuple[int, int]]:
    """Fixed-size windows whose borders are moved to the end of a G5 run, so no run is cut in two."""
    out = []
    n = len(text)
    lo = 0
    while lo < n:
        hi = min(lo + _WINDOW, n)
        stop = min(hi + 4097, n)
        while hi < stop and text[hi] in _RUN_CHARS:
            hi += 1
        out.append((lo, hi))
        lo = hi
    return out


def _g5_raw(fi: FileInfo, idx: TokIndex, out: list, w: Watch, windowed: bool) -> None:
    """G5 on text outside every token; windowed with caps for restricted files."""
    text = fi.text
    code = fi.fmt == "code" or fi.minified
    total = 0
    min_len = 16 if windowed else 12
    if windowed:
        ranges = _windows(text)
    else:
        ranges = list(idx.gaps(0, len(text)))
    for lo, hi in ranges:
        pool: list[tuple[float, int, int]] = []    # windowed: keep the most random-looking per window
        for m in _RUN.finditer(text, lo, hi):
            if not w.ok():
                return
            s, e = m.span()
            while e > s and text[e - 1] in ".-~":
                e -= 1
            while s < e and text[s] in ".-~":
                s += 1
            if e - s < min_len or e - s > 4096:
                continue
            q = text[s - 1:s] if s else ""
            if q in ("'", '"', "`") and text[e:e + 1] == q:
                if not looks_random(text[s:e], quoted=True):
                    continue
            elif not looks_random_raw(text[s:e], code):
                continue
            if windowed:
                v = text[s:e]
                pool.append((entropy(v) * min(len(v), 64) + 8 * char_kinds(v), s, e))
                continue
            out.append(_cand(fi, s, e, "generic", "G5"))
            total += 1
            if total >= _FILE_CAP:
                return
        if pool:
            if len(pool) > _WINDOW_CAP:
                pool = sorted(pool, reverse=True)[:_WINDOW_CAP]
            for _score, s, e in sorted(pool, key=lambda p: p[1]):
                out.append(_cand(fi, s, e, "generic", "G5"))
            total += len(pool)
            if total >= _FILE_CAP:
                return


def _g5_tokens(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    """G5 on the words of comments and prose (literals are handled in G1)."""
    for t in idx.toks:
        if not w.ok():
            return
        if t.role in ("comment", "prose"):
            _g5_words(fi, t.start, t.end, out)


# ================================================================================ G6: prose and comments

_SIGNAL_WORDS = frozenset({
    "login", "logon", "signin", "password", "passwords", "passwd", "pw", "pwd", "pass", "passcode", "passphrase",
    "unlock", "code", "pin", "creds", "cred", "credential", "credentials", "secret", "secrets", "token", "tokens",
    "key", "apikey", "rotate", "rotated", "rotation", "auth", "otp", "kennwort", "passwort", "zugang",
    "zugangsdaten", "zugangscode", "schlüssel", "geheim", "anmeldung", "contraseña", "contrasena", "clave",
    "senha", "wachtwoord", "hasło", "haslo", "lösenord", "losenord", "salasana", "parola", "heslo", "jelszó",
    "mdp", "пароль", "логин", "ключ", "токен"})
_SIGNAL_PREFIX = ("passw", "kennw", "passwort", "credential", "secret", "token", "apikey", "api_key", "api-key",
                  "login", "unlock", "passcode", "passphrase", "zugang", "contrase", "пароль")
_SIGNAL_SUB = ("密码", "口令", "パスワード", "비밀번호", "пароль", "暗証")
_STOP = frozenset("""
a an the and or but if then else when while of to in on at by for with from into onto over under about after
before is are was were be been being am do does did done has have had having it its this that these those there
here not no yes can could should would will shall may might must also just only still yet already again very
more most less much many some any all each every both either neither other another same such own so than too
our your their his her my we you they he she me us them i one two three new old first last next prev previous
please see use used using set get put make made need needs needed now later soon never always maybe until
since because via per as out up down off what which who whom whose why how where while
password passwords passwd login logon token tokens secret secrets credential credentials code codes pin key keys
user users username usernames account accounts admin root default demo test testing example sample value values
remove removed delete deleted rotate rotated rotation todo fixme note hack xxx temp temporary staging production
prod dev development local server service host box machine database db api access auth authentication
der die das und oder ist sind war waren mit für von zu im in auf den dem des ein eine einer eines noch nicht
alt alte alter altes neu neue neues bitte siehe hier dort nur auch schon wird wurde werden ist passwort kennwort
mot passe est le la les une un est
""".split())
_QUOTE_SPAN = re.compile(r"""`(?P<b>[^`\r\n]{4,200}+)`|"(?P<d>[^"\r\n]{4,200}+)"|(?<![\w])'(?P<s>[^'\r\n]{4,200}+)'(?![\w])""")
_USERPASS_WORD = re.compile(r"(?P<u>[\w.\-]{1,32}+):(?P<p>[^\s:/]{4,}+)")
_TRAIL_KEEP = frozenset("!?#*$%&@^+=~")
_PART_SPLIT = re.compile(r"[-_]")
_MARKERS = frozenset({"->", "=>", "→", "-->", "==>", ":", "=", "—", ":="})


def _is_signal(lw: str) -> bool:
    if lw in _SIGNAL_WORDS or lw.startswith(_SIGNAL_PREFIX):
        return True
    if any(s in lw for s in _SIGNAL_SUB):
        return True
    if "-" in lw or "_" in lw:
        return any(p in _SIGNAL_WORDS for p in _PART_SPLIT.split(lw) if p)
    return False


def _common_words() -> frozenset:
    try:
        from .. import data
        return data.load("common_words")
    except Exception:  # noqa: BLE001
        return frozenset()


def _g6(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    text = fi.text
    common = _common_words()
    segs = []
    for t in idx.toks:
        if t.role in ("comment", "prose"):
            segs.append(t)
        elif t.role == "string_literal" and t.end - t.start >= 16 and text.count(" ", t.start, t.end) >= 3:
            segs.append(t)
    if not segs:
        return
    # word stream: (start, end, lowercase stripped word, stream id)
    words: list[tuple[int, int, str, int]] = []
    marked: set[int] = set()                       # word right after a marker such as "->" or "="
    stream = 0
    last_line = -10
    for t in segs:
        if not w.ok():
            return
        ln = fi.line_of(t.start) if fi.line_starts else 1
        if ln - last_line > 2:
            stream += 1
        last_line = ln
        pending = False
        for m in _WS_WORD.finditer(text, t.start, t.end):
            raww = m.group()
            if raww in _MARKERS:
                pending = True
                continue
            s, e = _strip_word(text, m.start(), m.end())
            if e > s:
                if pending:
                    marked.add(len(words))
                words.append((s, e, text[s:e].lower(), stream))
            pending = raww.endswith(("->", "=>", "→"))
        _g6_quotes(fi, t, out)
    n = len(words)
    hot = bytearray(n)
    for i in marked:
        hot[i] = 1
    for i, (s, e, lw, sid) in enumerate(words):
        sig = _is_signal(lw.rstrip("!?:*"))
        if not sig and lw in ("remove", "entfernen") and i and words[i - 1][2] in ("todo", "fixme"):
            sig = True
        if not sig and lw == "passe" and i >= 2 and words[i - 2][2] == "mot":
            sig = True
        if not sig:
            continue
        for j in range(max(0, i - 8), min(n, i + 9)):
            if words[j][3] == sid:
                hot[j] = 1
    for i in range(n):
        if not hot[i]:
            continue
        if not w.ok():
            return
        s, e, lw, _sid = words[i]
        word = text[s:e]
        core = word.rstrip("!?:*")
        if _is_signal(core.lower()) or "://" in word:
            continue
        if e - s < 4:
            continue
        if core.isalpha() and (core.lower() in _STOP or core.lower() in common):
            continue
        if "(" in word or ")" in word:
            continue
        # trailing sentence punctuation is kept only for password-like words
        if word[-1] in _TRAIL_KEEP and char_kinds(word[:-1]) < 2:
            e -= 1
            while e > s and text[e - 1] in _TRAIL_KEEP:
                e -= 1
            if e - s < 4:
                continue
        out.append(_cand(fi, s, e, _C, "G6"))
        um = _USERPASS_WORD.fullmatch(text, s, e)
        if um and not um.group("u").isdigit():
            ps, pe = um.span("p")
            out.append(_cand(fi, ps, pe, _C, "G6", ident=um.group("u")))


def _g6_quotes(fi: FileInfo, t: Token, out: list) -> None:
    if t.role not in ("comment", "prose"):
        return
    text = fi.text
    for m in _QUOTE_SPAN.finditer(text, t.start, t.end):
        g = "b" if m.group("b") is not None else ("d" if m.group("d") is not None else "s")
        s, e = m.span(g)
        out.append(_cand(fi, s, e, "generic", "G6"))


# ================================================================================ G9: positional arguments

_CALL = re.compile(r"(?<![\w$])(?P<fn>[A-Za-z_$][\w$]*+(?:\.[A-Za-z_$][\w$]*+)*+)[ \t]*+\(")
_HOSTISH = re.compile(r"(?:localhost|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::\d+)?|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)")
_USERISH = re.compile(r"[a-z_][a-z0-9_.\-]{1,31}")
_ARG_PREFIX = frozenset("rbufRBUF@$ \t")
_G9_MAX_LINE = 4000


def _g9(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    if fi.fmt not in ("code", "shell", "text", "markdown", "dockerfile", "hcl"):
        return
    text = fi.text
    by_line: dict[int, list[Token]] = {}
    for t in idx.toks:
        if t.role == "string_literal":
            by_line.setdefault(fi.line_of(t.start) if fi.line_starts else 1, []).append(t)
    for ln, toks in by_line.items():
        if len(toks) < 2:
            continue
        if not w.ok():
            return
        ls, le = fi.line_span(ln) if fi.line_starts else (0, len(text))
        if le - ls > _G9_MAX_LINE:
            continue
        lits = [(t.start - len(t.quote), t.end + len(t.quote), t) for t in toks]
        for m in _CALL.finditer(text, ls, le):
            args = _call_args(text, m.end(), le, lits)
            if args is None:
                continue
            strs = [t for t in args if t is not None]
            if len(strs) < 2:
                continue
            vals = [text[t.start:t.end] for t in strs]
            anchor = [i for i, v in enumerate(vals) if _HOSTISH.fullmatch(v) or _USERISH.fullmatch(v)]
            if not anchor:
                continue
            fn = m.group("fn").rsplit(".", 1)[-1]
            for i, t in enumerate(strs):
                if t.end - t.start < 4:
                    continue
                if i in anchor and len(anchor) == len(strs) and len(vals[i]) < 4:
                    continue
                if i in anchor and (_HOSTISH.fullmatch(vals[i]) and "." in vals[i] or vals[i] == "localhost"):
                    continue
                out.append(Candidate(fi.rel, t.start, t.end, "", _C, {"G9"}, "", identifier=fn))


def _call_args(text: str, p: int, hi: int, lits) -> list | None:
    """Arguments of a call whose '(' ends right before p: one entry per argument, the literal Token when the
    argument is exactly one string literal, else None. None overall when the call does not close."""
    args: list = []
    depth = 0
    cur_lit = None
    cur_lits = 0
    cur_other = False
    li = 0
    while li < len(lits) and lits[li][0] < p:
        li += 1
    while p < hi:
        if li < len(lits) and lits[li][0] <= p:
            if depth == 0:
                cur_lit = lits[li][2]
                cur_lits += 1
            p = max(p + 1, lits[li][1])
            li += 1
            continue
        c = text[p]
        if c in "([{":
            depth += 1
            cur_other = True
        elif c in ")]}":
            if depth == 0:
                if cur_lits or cur_other:
                    args.append(cur_lit if cur_lits == 1 and not cur_other else None)
                return args
            depth -= 1
        elif c == "," and depth == 0:
            args.append(cur_lit if cur_lits == 1 and not cur_other else None)
            cur_lit, cur_lits, cur_other = None, 0, False
        elif c not in _ARG_PREFIX:
            cur_other = True
        p += 1
    return None


# ================================================================================ G12: PEM and multi-line keys

_PEM_BEGIN = re.compile(r"-----BEGIN (?P<label>[A-Z0-9 ]{0,40}?)PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}?PRIVATE KEY(?: BLOCK)?-----")
_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{4,}+")
_ESC_NL = re.compile(r"(?:\\+[rn])+")
_PUTTY = re.compile(r"PuTTY-User-Key-File-\d+:")
_PUTTY_PRIV = re.compile(r"Private-Lines:[ \t]*(\d{1,4})")
_PEM_MAX_LINES = 400
_CODE_WORD = re.compile(r"[A-Za-z0-9]{2,}")


def _code_beside(text: str, s: int, e: int, runs) -> bool:
    """A body line holds its base64 run and nothing else but quotes, concatenation and \\n escapes; a word
    beside a short run (join($parts), chunk_split($s, 64)) means the line is code that follows a lone BEGIN
    marker, not key material."""
    rest, pos = [], s
    for rs, re_ in runs:
        rest.append(text[pos:rs])
        pos = re_
    rest.append(text[pos:e])
    return bool(_CODE_WORD.search(_ESC_NL.sub(" ", "".join(rest))))


def _pem_line_runs(text: str, s: int, e: int):
    """Base64 runs of one body line: the longest run plus every run >= 16 (escapes like \\n excluded)."""
    runs = []
    pos = s
    for piece in _ESC_NL.split(text[s:e]):
        if piece and ":" not in piece:
            for m in _B64_RUN.finditer(piece):
                runs.append((pos + m.start(), pos + m.end()))
        pos += len(piece)
        if pos < e:
            em = _ESC_NL.match(text, pos, e)
            if em:
                pos = em.end()
    if not runs:
        return []
    longest = max(runs, key=lambda r: r[1] - r[0])
    return [r for r in runs if r == longest or r[1] - r[0] >= 16]


def _g12(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    text = fi.text
    if "PRIVATE KEY" in text:
        for m in _PEM_BEGIN.finditer(text):
            if not w.ok():
                return
            group = f"pem:{fi.rel}:{m.start()}"
            le = text.find("\n", m.end())
            le = len(text) if le < 0 else le
            if le > 0 and text[le - 1] == "\r":
                le -= 1
            rest_end = le
            em = _PEM_END.search(text, m.end(), le)
            if em:
                rest_end = em.start()
            # single-line form: body follows on the same line, separated by \n escapes
            if _ESC_NL.search(text, m.end(), rest_end) or em:
                pos = m.end()
                for piece in _ESC_NL.split(text[m.end():rest_end]):
                    if piece and ":" not in piece:
                        for r in _B64_RUN.finditer(piece):
                            if r.end() - r.start() < 16 and (piece[:r.start()] + piece[r.end():]).strip(" \t\"'`"):
                                continue         # "-----BEGIN ...-----\n" . join(...): code, not a body piece
                            out.append(_cand(fi, pos + r.start(), pos + r.end(), "private_key", "G12",
                                             group=group))
                    pos += len(piece)
                    nm = _ESC_NL.match(text, pos, rest_end)
                    if nm:
                        pos = nm.end()
                if em:
                    continue
            else:
                for r in _B64_RUN.finditer(text, m.end(), rest_end):
                    if r.end() - r.start() >= 16:
                        out.append(_cand(fi, r.start(), r.end(), "private_key", "G12", group=group))
            _pem_body(fi, le, group, out)
    if "PuTTY-User-Key-File" in text:
        for m in _PUTTY.finditer(text):
            group = f"ppk:{fi.rel}:{m.start()}"
            pm = _PUTTY_PRIV.search(text, m.end(), m.end() + 20000)
            if pm:
                count = int(pm.group(1))
                pos = text.find("\n", pm.end())
                for _ in range(min(count, _PEM_MAX_LINES)):
                    if pos < 0:
                        break
                    s = pos + 1
                    e = text.find("\n", s)
                    e = len(text) if e < 0 else e
                    be = e - 1 if e > s and text[e - 1] == "\r" else e
                    for rs, re_ in _pem_line_runs(text, s, be):
                        out.append(_cand(fi, rs, re_, "private_key", "G12", group=group))
                    pos = e if e < len(text) else -1
            # Private-MAC is a checksum over the file, not key material: knowing it reveals nothing of the key


def _pem_body(fi: FileInfo, le: int, group: str, out: list) -> None:
    """Multi-line body after a BEGIN line ending at offset le (its line terminator)."""
    text = fi.text
    n = len(text)
    pos = le
    empties = 0
    for _ in range(_PEM_MAX_LINES):
        if pos >= n:
            return
        s = pos + 1 if text[pos] in "\r\n" else pos
        if text[pos] == "\r" and s < n and text[s] == "\n":
            s += 1
        e = s
        while e < n and text[e] not in "\r\n":
            e += 1
        pos = e
        if s >= n:
            return
        em = _PEM_END.search(text, s, e)
        body_end = em.start() if em else e
        if text.find("-----BEGIN", s, body_end) >= 0:
            return
        runs = _pem_line_runs(text, s, body_end)
        if not runs:
            if text[s:body_end].strip(" \t\"'`+,;\\"):
                if ":" in text[s:body_end]:          # armour header: Proc-Type, DEK-Info, Version, Comment
                    continue
                return
            empties += 1
            if empties > 2 or em:
                return
            continue
        if max(re_ - rs for rs, re_ in runs) < 16 and _code_beside(text, s, body_end, runs):
            return                               # the marker had no body here: this is the next line of code
        empties = 0
        for rs, re_ in runs:
            out.append(_cand(fi, rs, re_, "private_key", "G12", group=group))
        if em:
            return


# ================================================================================ driver and plain-text scan

_JSON_ESC = re.compile(r'\\(?:u[0-9a-fA-F]{4}|["\\/nrtbf])')
_JSON_SIMPLE = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "r": "\r", "t": "\t", "b": " ", "f": " "}
_ESC_MIN = 64              # escaped quotes / line breaks a text needs before its unescaped view is scanned


def _g3_escaped(fi: FileInfo, idx: TokIndex, out: list, w: Watch) -> None:
    """Keyword assignments and URL passwords in the JSON-unescaped view of a restricted file (a dump of records
    whose fields hold whole documents: ``"body": "...\\n$password=\\"...\\";\\n..."``). The escapes hide the
    quotes and line ends the G3 patterns need, and restricted files have no lexer to undo them. A hit counts only
    where the value contains no escape, so its unescaped text is its own source text."""
    import bisect
    import dataclasses
    import time
    text = fi.text
    if text.count('\\"') + text.count("\\n") < _ESC_MIN:
        return
    t0 = time.monotonic()
    parts: list[str] = []
    dpos: list[int] = []                      # (decoded, source) offsets where an escape starts and ends
    rpos: list[int] = []
    p = d = 0
    for m in _JSON_ESC.finditer(text):
        s = m.start()
        if s > p:
            parts.append(text[p:s])
            d += s - p
        g = m.group()
        ch = (chr(int(g[2:], 16)) if g[1] == "u" else _JSON_SIMPLE[g[1]])
        if g[1] == "u" and (ch in "\r\n" or not ch.isprintable()):
            ch = " "                          # one char per escape; only the short forms break lines
        dpos.append(d)
        rpos.append(s)
        parts.append(ch)
        d += 1
        p = m.end()
        dpos.append(d)
        rpos.append(p)
    parts.append(text[p:])
    dec = "".join(parts)
    w.end += time.monotonic() - t0            # the linear decoding pass does not eat the scan's budget
    view = dataclasses.replace(fi, text=dec, line_starts=[])
    found: list = []
    _g3_text(view, TokIndex([]), found, w)
    if "://" in dec:
        for m in _URL_CRED.finditer(dec):
            if not w.ok():
                break
            found.append(_cand(view, m.start("pw"), m.end("pw"), "url_cred", "G3", ident="url_password"))

    def src(x: int) -> int:
        i = bisect.bisect_right(dpos, x) - 1
        return x if i < 0 else rpos[i] + (x - dpos[i])

    for c in found:
        s = src(c.start)
        e = s + (c.end - c.start)
        if text[s:e] != c.value:
            continue                          # the value spans an escape: no clean source span
        out.append(Candidate(fi.rel, s, e, c.value, c.kind, set(c.generators), c.syntax_role,
                             identifier=c.identifier))


_FULL = (("G1", _g1), ("G1g", _g1_gaps), ("G3", _g3_tokens), ("G2", _g2), ("G3t", _g3_text), ("G4", _g4), ("G5", _g5_tokens),
         ("G6", _g6), ("G9", _g9), ("G12", _g12))


def generate(fi: FileInfo, tokens: list[Token], budget: float | None = None,
             index: TokIndex | None = None) -> list[Candidate]:
    """G1-G6, G9, G12 for one file (restricted files: G2, windowed G5, G12)."""
    idx = index if index is not None else TokIndex(tokens)
    out: list[Candidate] = []
    if fi.restricted:
        steps = (("G2", _g2), ("G5w", None), ("G12", _g12), ("G3e", _g3_escaped))
    else:
        steps = _FULL + (("G5r", None),)
    for name, fn in steps:
        w = Watch(budget)
        try:
            if fn is not None:
                fn(fi, idx, out, w)
            else:
                _g5_raw(fi, idx, out, w, windowed=fi.restricted)
        except Exception as exc:  # noqa: BLE001 - one generator failing must not cost the others
            log(f"cred.{name} failed on {fi.rel}: {type(exc).__name__}", "warn")
        if w.expired:
            log(f"cred.{name} hit its time budget on {fi.rel}", "warn")
    return out


_USERPASS = re.compile(r"[^\s:@/]{1,64}:[^\s]{3,}")


def scan_plain(text: str) -> list[tuple[int, int, str]]:
    """Credential spans in bare text (decoded or joined values): G2 formats, keyword assignments,
    authorization values, URL passwords, PEM markers and a whole-text ``user:pass``."""
    out: list[tuple[int, int, str]] = []
    if not text:
        return out
    for s, e in _g2_spans(text):
        out.append((s, e, _T))
    for m in _ASSIGN.finditer(text):
        if not credential_stem(m.group("key")):
            continue
        le = text.find("\n", m.end())
        v = _value_at(text, m.end(), len(text) if le < 0 else le)
        if v and v[1] - v[0] >= 4:
            out.append((v[0], v[1], _C))
    for m in _SCHEME_VAL.finditer(text):
        out.append((m.start("v"), m.end("v"), _T))
    if "://" in text:
        for m in _URL_CRED.finditer(text):
            out.append((m.start("pw"), m.end("pw"), "url_cred"))
    if "PRIVATE KEY" in text:
        for m in _PEM_BEGIN.finditer(text):
            out.append((m.start(), len(text), "private_key"))
    st = text.strip()
    if _USERPASS.fullmatch(st) and "://" not in st:
        a = text.find(st)
        c = st.index(":")
        out.append((a + c + 1, a + len(st), _C))
    return out
