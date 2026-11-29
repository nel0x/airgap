"""Per-candidate features (spec 8.2): shape, alphabet, entropy, complexity, dictionary share, identifier
semantics, decoded-text class, file context and repo frequencies.

Everything here is hand-written: regexes, word lists, thresholds. No learned weights (rule C1).
Expensive checks look at most at ``MAX_ANALYSE`` characters of a value and at a window of the line.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import re
from collections import Counter, defaultdict
from functools import lru_cache

from . import data
from .util import alphabet_class, char_classes, entropy

MAX_ANALYSE = 4096        # longer values are only partially analysed
WINDOW = 160              # chars of line context left and right of a value


# ----------------------------------------------------------------------------------------------------------
# small essential fallback lists (unioned with data.load(...); the full lists live in airgap/data/)
# ----------------------------------------------------------------------------------------------------------

_FB_COMMON_WORDS = frozenset("""
the and for are but not you all any can had her was one our out day get has him his how man new now old see
two way who boy did its let put say she too use add api app auth back base bind body boot build cache call
case check class clean client close code column config connect content context copy core count create data
date debug default delete deploy dev device direct disable domain done download driver email empty enable
end entry env error event example exit export false fetch field file filter final first flag format found
from function group handler hash header health hello help hidden home host http https image import index info
init input insert install internal invalid item json key label language last level library limit line link
list load local lock log login logout main manager map master match max message meta method min mode model
module name network next node none normal null number object offset open option order output owner package
page param parent parse pass password path payload ping plugin policy port post prefix primary print private
process prod production profile project property provider proxy public query queue random read ready record
redirect refresh region remote remove render reply report request require reset resource response result
retry return role root route rule run sample save scope script search secret section select send server
service session set setting setup shared show sign size skip sort source split start state static status
step stop storage store string style success summary support sync system table tag target task template
test text theme time timeout title token tool total trace true type update upload user username util valid
value version view warn warning web window word work worker write wrong yes zone admin account address
amount apple banana blue green red black white orange summer winter spring autumn sale campaign release
garden house water fire stone river mountain forest light dark night morning evening world hello welcome
secret simple super basic standard premium alpha beta gamma delta omega north south east west city country
street road bridge station market school office team company customer order invoice payment billing
haus hafen himmel sonne wasser stadt strasse garten baum blume berg wald fluss bahn brot apfel kuchen
sommer winter herbst urlaub zeit tag nacht welt liebe freund kunde rechnung zahlung passwort schluessel
geheim benutzer anmelden konto bayern bremen hamburg berlin munich leipzig frankfurt koeln dresden
""".split())

_FB_FIRST_NAMES = frozenset("""
anna ben clara david elias emma felix finn hannah jan jonas julia laura lea lena leon lina luca lukas
marie max mia noah paul sarah sofia sophie tim tom david nico niklas jana katharina michael thomas andreas
stefan peter martin markus christian daniel tobias sebastian florian alexander maria ursula monika petra
sabine susanne andrea claudia nicole anja julian moritz emil oskar ida mila frieda greta jakob karl hans
john jane james mary robert patricia william linda richard barbara joseph susan charles jessica alice
bob carol dave eve frank grace heidi ivan judy mallory oscar peggy trent victor walter erika
""".split())

_FB_PUBLIC_DOMAINS = frozenset("""
github.com githubusercontent.com github.io gitlab.com bitbucket.org google.com googleapis.com gstatic.com
googleusercontent.com amazonaws.com amazon.com cloudfront.net azure.com microsoft.com microsoftonline.com
windows.net azurewebsites.net live.com office.com outlook.com apple.com icloud.com cloudflare.com
slack.com sentry.io stripe.com twilio.com sendgrid.net sendgrid.com mailgun.net mailgun.org heroku.com
herokuapp.com docker.io docker.com npmjs.org npmjs.com yarnpkg.com pypi.org pythonhosted.org python.org
rubygems.org maven.org apache.org gnu.org debian.org debian.net ubuntu.com centos.org fedoraproject.org
redhat.com wikimedia.org wikipedia.org gnome.org freedesktop.org kernel.org jenkins.io terraform.io
hashicorp.com auth0.com okta.com openai.com anthropic.com huggingface.co digitalocean.com
facebook.com twitter.com x.com linkedin.com youtube.com mozilla.org w3.org ietf.org schema.org
golang.org go.dev rust-lang.org crates.io nodejs.org jsdelivr.net unpkg.com cdnjs.com jquery.com
letsencrypt.org gravatar.com paypal.com shopify.com atlassian.net atlassian.com jira.com sourceforge.net
readthedocs.io readthedocs.org stackoverflow.com medium.com example.com example.org example.net
""".split())

_FB_FREEMAIL = frozenset("""
gmail.com googlemail.com web.de gmx.de gmx.net gmx.at gmx.ch t-online.de yahoo.com yahoo.de outlook.com
hotmail.com hotmail.de live.com live.de icloud.com me.com mac.com posteo.de mail.de aol.com protonmail.com
proton.me freenet.de arcor.de mailbox.org yandex.ru mail.ru qq.com 163.com
""".split())

_FB_ROLE_MAILBOXES = frozenset("""
info hello hi support help billing careers jobs press media privacy security noreply no-reply donotreply
do-not-reply sales team office admin administrator contact webmaster postmaster hostmaster abuse mail
service services marketing newsletter news feedback hr legal compliance accounts accounting finance invoice
invoices orders shop store ops devops dev it root bot alerts alert notifications notify monitoring status
""".split())

_FB_PLACEHOLDER_WORDS = frozenset("""
changeme change_me change-me changeit replace_me replaceme replace-me your_password yourpassword
your-password your_token your_api_key your-api-key yourapikey your_secret placeholder redacted hidden
masked dummy example sample none null nil undefined true false todo fixme tbd xxx xxxx xxxxx xxxxxx
secret password passwd token apikey api_key foo bar baz foobar qux test testing empty default notset
not_set unset n/a na insert_here enter_here pass pwd pw mypassword mysecret mytoken secretpassword
""".split())

_FB_COMMON_CREDENTIALS = frozenset("""
admin root password postgres test guest user changeme secret 123456 1234 12345 12345678 qwerty letmein
default demo toor pass mysql oracle sa administrator welcome master
""".split())

_FB_TLDS = frozenset("""
com org net edu gov mil int io co ai app dev cloud systems tech online site info biz me tv cc ly gg sh
de at ch nl be fr it es pt pl cz sk hu ro bg gr se no dk fi is ie uk eu ru ua by lt lv ee us ca mx br ar
cl pe jp cn kr tw hk sg in au nz za ng ke eg tr il ae sa ir pk id my th vn ph lu li mc md rs hr si ba
corp internal local lan intranet invalid test example localhost arpa zone network services solutions
digital agency group company global world space xyz top club store shop blog news media live email
""".split())

# Labels inside an organisation domain (spec 8.6)
_FB_INFRA_LABELS = frozenset("""
db database vault redis kafka queue mq rabbitmq amqp bastion jump vpn ldap replica primary secondary cache
k8s kube ci cd prod production stg staging stage preprod uat qa int intra internal admin grafana kibana
jenkins argocd argo gitlab sonar sonarqube nexus artifactory prometheus alertmanager elastic es consul
nomad etcd zookeeper mongo mongodb mysql postgres postgresql pg sql mssql oracle backup backups nfs smb
sftp ftp ssh git svn jira confluence wiki keycloak sso auth iam mail smtp imap exchange ad dc dns ntp
monitoring metrics logs logging splunk airflow spark hadoop hdfs minio s3 storage files fileserver
worker workers node nodes master cluster mgmt management console dashboard dashboards internal-api
""".split())

_FB_PUBLIC_LABELS = frozenset("""
www status shop store careers jobs docs doc blog help support about news press web site home landing
portal kunden customers community forum developer developers cdn static assets media img images
registry download downloads mirror releases login account app my
""".split())

_CODE_FILE_EXT = frozenset("""
py js ts jsx tsx json yaml yml toml ini cfg conf md rst txt sh bash zsh ps1 bat cmd rb php go rs java kt
kts scala swift c h cc cpp hpp cs fs vb pl pm lua r m mm sql html htm xml css scss sass less vue svelte
lock log csv tsv env properties gradle cmake mk make proto graphql gql tf hcl dockerfile png jpg jpeg gif
svg ico pdf zip gz tar tgz bz2 xz jar war whl egg so dll exe bin dat db sqlite pem crt key cer der p12
pfx pub asc gpg sig map min tmpl tpl j2 erb ejs hbs mustache twig jinja ipynb pyc class o a out
""".split())


@lru_cache(maxsize=None)
def wordlist(name: str) -> frozenset[str]:
    fb = {"common_words": _FB_COMMON_WORDS, "first_names": _FB_FIRST_NAMES,
          "public_domains": _FB_PUBLIC_DOMAINS, "role_mailboxes": _FB_ROLE_MAILBOXES,
          "placeholder_words": _FB_PLACEHOLDER_WORDS, "common_credentials": _FB_COMMON_CREDENTIALS,
          "tlds": _FB_TLDS, "infra_labels": _FB_INFRA_LABELS, "public_labels": _FB_PUBLIC_LABELS,
          "freemail": _FB_FREEMAIL}.get(name, frozenset())
    try:
        loaded = data.load(name)
    except Exception:  # noqa: BLE001  lists are optional
        loaded = frozenset()
    return frozenset(fb) | loaded


def example_values() -> frozenset[str]:
    try:
        return data.load("example_values")
    except Exception:  # noqa: BLE001
        return frozenset()


# ----------------------------------------------------------------------------------------------------------
# identifier semantics
# ----------------------------------------------------------------------------------------------------------

_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")

STRONG_WORDS = frozenset("""
password passwords passwd passwort pwd pw pass passphrase passcode secret secrets token tokens apikey
credential credentials creds cred auth authorization bearer privatekey kennwort pword secretkey
accesskey clientsecret sessionid jsessionid phpsessid sid csrftoken xsrftoken authtoken
""".split())
STRONG_COMPACT = ("password", "passwd", "passwort", "passphrase", "passcode", "secret", "token", "apikey",
                  "credential", "privatekey", "accesskey", "secretkey", "signingkey", "masterkey",
                  "encryptionkey", "sharedsecret", "clientsecret", "sessionid", "sessiontoken", "kennwort",
                  "authkey", "authtoken", "privkey")
WEAK_WORDS = frozenset("key keys cookie session otp pin nonce salt seed hmac license licence dsn".split())
KEY_NEG_QUALIFIERS = frozenset("""
public pub primary foreign sort cache partition idempotency lookup map dict row column field translation
i18n l10n message msg label hot shortcut keyboard keycode keystroke keyword composite unique index
registry storage s3 object bucket redis kv dedup dedupe group react list item legend
""".split())
PUBLIC_QUALIFIERS = frozenset("public pub publishable site sitekey".split())
USERNAME_WORDS = frozenset("user username usr uname login uid account accountname userid loginname "
                           "principal benutzer benutzername".split())
HASH_WORDS = frozenset("""
commit sha sha1 sha256 sha384 sha512 md5 digest checksum integrity hash hashes build revision rev release
etag fingerprint crc crc32 oid shasum hashsum
""".split())
ID_WORDS = frozenset("id ids uuid guid requestid traceid spanid correlationid trace span correlation "
                     "request tenant project instance installation device".split())
META_SUFFIX = frozenset("""
id ids name names file files path paths env envvar var variable alg algo algorithm type types header
headers url urls uri endpoint version versions expires expiry expiration created updated hint label
labels format length len size count hash fingerprint mode method scheme provider backend policy scope
scopes region field fields param params dir location source prefix suffix timeout ttl lifetime enabled
alias aliases store_type storetype keystore truststore
required strength rule rules description desc title message msg text error errors help prompt column
attr attribute option flag ref reference kind class encoding store issuer audience realm domain
""".split())
META_SUFFIX2 = frozenset(("rotated at", "key id", "test vector", "vault path", "expires at", "created at",
                          "updated at", "issued at", "secret name", "key name", "valid until",
                          "max age", "file path", "env var"))
# words that hint at a secret without naming it; they only count together with a random-looking value
HINT_WORDS = frozenset("phrase unlock magic sesame passkey passcode geheim zugang schluessel schlussel "
                       "kennung".split())
CRYPTO_PUBLIC_FIELDS = frozenset("""
iv aad tag plaintext ciphertext pt ct msg message md digest output expected result input publickey
public pubkey peerkey qx qy count len mlen clen tlen ivlen keylen taglen operation cipher mode
""".split())


def split_words(s: str) -> list[str]:
    return [w.lower() for w in _CAMEL.findall(s or "")]


def recover_identifier(ident: str, window: str) -> str:
    """The lexer gives a lower-cased identifier; find its original spelling in the line window."""
    if not ident:
        return ""
    i = window.lower().find(ident)
    return window[i:i + len(ident)] if i >= 0 else ident


@lru_cache(maxsize=65536)
def ident_semantics(orig: str) -> tuple[str, bool, tuple[str, ...]]:
    """-> (class, base_has_cred, words). class: none|metadata|username|public|cred_strong|cred_weak|
    hash|id|crypto_public|neutral."""
    words = tuple(split_words(orig))
    if not words:
        return "none", False, words
    compact = "".join(words)
    strong_any = any(w in STRONG_WORDS for w in words) or any(s in compact for s in STRONG_COMPACT)
    weak_any = any(w in WEAK_WORDS for w in words)
    last = words[-1]
    last2 = " ".join(words[-2:]) if len(words) >= 2 else ""
    if compact in ("sessionid", "jsessionid", "phpsessid", "sid") or (len(words) >= 2 and words[-2:] in
                                                                       (("session", "id"), ("sess", "id"))):
        return "cred_strong", True, words
    if len(words) >= 2 and (last in META_SUFFIX or last2 in META_SUFFIX2):
        base = words[:-2] if last2 in META_SUFFIX2 else words[:-1]
        bc = "".join(base)
        base_cred = (any(w in STRONG_WORDS or w in WEAK_WORDS for w in base)
                     or any(s in bc for s in STRONG_COMPACT))
        return "metadata", base_cred, words
    if last in USERNAME_WORDS and not (len(words) >= 2 and words[-2] in ("api", "client")):
        return "username", False, words
    if any(w in PUBLIC_QUALIFIERS for w in words) and not any(
            w in ("private", "priv", "secret", "secrets") for w in words):
        return "public", False, words
    if strong_any:
        return "cred_strong", True, words
    if weak_any:
        if any(w in KEY_NEG_QUALIFIERS for w in words):
            return "neutral", False, words
        return "cred_weak", True, words
    if any("salt" in w or "nonce" in w for w in words):
        return "cred_weak", True, words           # run-together names: pwsalt, authnonce, noncesalt
    if compact in CRYPTO_PUBLIC_FIELDS or last in ("iv", "aad", "plaintext", "ciphertext", "info") \
            or (len(last) > 5 and last.endswith("info")):
        # "info" is the public context string of a key derivation (and a description everywhere else);
        # names that also carry a credential word were decided above
        return "crypto_public", False, words
    if any(w in HASH_WORDS for w in words):
        return "hash", False, words
    if last in ID_WORDS or compact in ID_WORDS:
        return "id", False, words
    if any(w in HINT_WORDS for w in words):
        return "cred_hint", False, words
    return "neutral", False, words


# ----------------------------------------------------------------------------------------------------------
# value shapes
# ----------------------------------------------------------------------------------------------------------

RE_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
RE_ULID = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}\Z")
RE_SEMVER = re.compile(r"[vV]?\d{1,6}(?:\.\d{1,6}){1,3}(?:[-+][0-9A-Za-z.+-]{1,40})?\Z")
RE_DATE = re.compile(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[T ]\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?"
                     r"\s?(?:Z|[+-]\d{2}:?\d{2}|UTC|GMT)?)?\Z|\d{1,2}[./]\d{1,2}[./]\d{2,4}\Z"
                     r"|\d{1,2}:\d{2}(?::\d{2})?\Z")
RE_NUMBER = re.compile(r"[+-]?(?:\d+(?:[.,_]\d+)*(?:[eE][+-]?\d+)?|0[xX][0-9a-fA-F]+|0[bB][01]+|\.\d+)\Z")
RE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,20}://\S")
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\Z")
RE_ENVNAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\Z")
RE_FUNCCALL = re.compile(r"[A-Za-z_$][\w$.]{0,80}\(.*\)\Z")
RE_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?(?::(\d{1,5}))?\Z")
RE_HOSTNAME = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,10}[A-Za-z]{2,24}\Z")
RE_HOST_IN = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,10}[A-Za-z]{2,24}"
                        r"(?![\w-])")
RE_MIME = re.compile(r"(?:application|text|image|audio|video|multipart|font|message|model)/[\w.+-]+"
                     r"(?:\s*;\s*[\w-]+=[\w.-]+)*\Z", re.I)
RE_HEADER_NAME = re.compile(r"(?:X-)?[A-Z][a-z]+(?:-[A-Z][A-Za-z0-9]*)+\Z|X-[A-Za-z0-9-]+\Z")
RE_PLACEHOLDER = re.compile(
    r"\$\{[^}]*\}|\{\{[^}]*\}\}|%\([^)]*\)[sdifr]|<[^<>]{1,60}>|\$\([^)]*\)|#\{[^}]*\}|%[A-Z_][A-Z0-9_]*%"
    r"|@[A-Z_][A-Z0-9_]*@|\{[A-Za-z_][\w.]*\}|\$[A-Z_][A-Z0-9_]*\b|\[\[[^\]]*\]\]|__[A-Z][A-Z0-9_]*__")
RE_PLACEHOLDER_FULL = re.compile(
    r"(?:\$\{[^}]*\}|\{\{.*\}\}|%\([^)]*\)[sdifr]|<[^<>]{1,80}>|\$\([^)]*\)|#\{[^}]*\}|%[A-Za-z_]\w*%"
    r"|@[A-Za-z_]\w*@|\{[A-Za-z_][\w.]*\}|\$[A-Za-z_]\w*|\[\[[^\]]*\]\]|__[A-Z][A-Z0-9_]*__"
    r"|[xX*•.#?-]{3,}|[xX]{2,}[-_xX0-9]*|your[-_ ].*|<.*|.*>|ENC\[.*|\$ANSIBLE_VAULT.*|\{AQAAAB.*)\Z")
RE_FORMAT = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[sdifxXeEgGcrob]|\{\d*\}|\{[a-z_]+(?::[^}]*)?\}|%v|%q")
RE_PATH = re.compile(r"(?:~|\.{1,2}|[A-Za-z]:)?[\\/](?:[\w.@+-]+[\\/])*[\w.@+-]*\Z")
RE_FILE_REF = re.compile(r"[\w.-]+(?:/[\w.-]+)+\.([A-Za-z0-9]{1,5})")
RE_FILE_NAME = re.compile(r"[\w$@+-]+(?:\.[\w$@+-]+)*\.([A-Za-z][A-Za-z0-9]{0,4})")
RE_REL_PATH = re.compile(r"[\w.-]+(?:/[\w.-]+){2,}/?\Z")
RE_PW_HASH = re.compile(r"\$(?:2[abxy]?|argon2(?:id|i|d)|scrypt|pbkdf2(?:-sha\d+)?|[156]|sha(?:256|512)?"
                        r"|apr1|y|7|gy|md5)\$|pbkdf2_sha\d+\$|bcrypt\$|\{(?:SSHA|SHA|SMD5|MD5|CRYPT|PBKDF2"
                        r"|SSHA256|SSHA512)\}", re.I)
RE_ENCRYPTED = re.compile(r"\{AQAAAB|\$ANSIBLE_VAULT;|ENC\[[A-Z0-9_]+,|^enc:|^vault:v\d+:|^ENC\("
                          r"|^k[1-4]\.(?:seal|local-wrap|secret-wrap|local-pw|secret-pw)\.", re.I)
RE_HASH_PREFIX = re.compile(r"(?:sha(?:1|224|256|384|512)|md5)[-:=]", re.I)
RE_SSH_PUBKEY = re.compile(r"(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com)"
                           r"\s*$")
RE_SSH_BLOB = re.compile(r"AAAA(?:B3NzaC1|C3NzaC1lZDI1NTE5|E2VjZHNhLXNoYTIt|B3NzaC1kc3M|GHNrLXNzaC1)")
RE_GA_COOKIE = re.compile(r"GA\d\.\d\.[\w.-]+\Z|GS\d\.\d\.[\w.-]+\Z")
RE_REGEX_LIKE = re.compile(r"\\[dDwWsSbB.]|\[\^?[^\]]{1,40}\]|\(\?[:=!<P]|[*+?]\)|\^\(|\)\$|\\\.|\{\d+,?\d*\}")
RE_JWT = re.compile(r"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*\Z")

# structured token formats from public provider docs (own regexes)
RE_TOKEN = re.compile(
    r"(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\Z"
    r"|gh[pousr]_[A-Za-z0-9]{30,}\Z|github_pat_[A-Za-z0-9_]{50,}\Z|glpat-[A-Za-z0-9_-]{20,}\Z"
    r"|xox[abposre]-[A-Za-z0-9-]{10,}\Z|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\Z"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\Z|AIza[0-9A-Za-z_-]{30,}\Z|npm_[A-Za-z0-9]{30,}\Z"
    r"|pypi-[A-Za-z0-9_-]{40,}\Z|SG\.[\w-]{16,}\.[\w-]{16,}\Z|hf_[A-Za-z0-9]{30,}\Z"
    r"|dop_v1_[a-f0-9]{64}\Z|shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\Z|xapp-\d-[A-Za-z0-9-]{20,}\Z"
    r"|eyJ[\w-]{10,}\.eyJ[\w-]{5,}\.[\w-]{10,}\Z|v[1-4]\.(?:local|public)\.[\w-]{20,}(?:\.[\w-]+)?\Z"
    r"|k[1-4]\.(?:local|secret|local-wrap|secret-wrap|local-pw|secret-pw|seal)\.[\w.-]{20,}\Z"
    r"|key-[a-f0-9]{32}\Z|AC[a-f0-9]{32}\Z|SK[a-f0-9]{32}\Z|[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\Z"
    r"|glc_[A-Za-z0-9+/=_-]{30,}\Z|ATATT[A-Za-z0-9_=-]{40,}\Z|lin_api_[A-Za-z0-9]{30,}\Z")
RE_TOKEN_PREFIX = re.compile(r"(?:sk|rk)[-_](?:live|test)[-_]|sk-(?:ant|proj)-|gh[pousr]_|github_pat_|glpat-"
                             r"|xox[abposr]-|AKIA[A-Z0-9]{8}|ASIA[A-Z0-9]{8}|AIza|npm_|pypi-|SG\.|hf_|dop_v1_"
                             r"|shpat_|xapp-|eyJhbGci|eyJ0eXAi")
RE_PUBLIC_TOKEN = re.compile(r"pk_(?:live|test)_|k[1-4]\.(?:public|lid|pid|sid)\.|[\w-]+\.apps\."
                             r"googleusercontent\.com\Z|6L[\w-]{38}\Z")
RE_USERPASS = re.compile(r"([^\s:]{1,64}):(\S{3,200})\Z")
RE_CURSOR = re.compile(r"(?:[A-Za-z_]+:\d+:){1,}[A-Za-z_]+:\d+\Z|.*\b(?:offset|cursor|page|limit|after|"
                       r"before|position|pos)\b", re.I)
RE_HEADER_VALUE = re.compile(r"(?:no-cache|no-store|must-revalidate|private|public|max-age=\d+|gzip|deflate|br"
                             r"|identity|keep-alive|close|chunked|upgrade|websocket|bytes|none|nosniff|"
                             r"[a-z]{2}(?:-[A-Z]{2})?(?:,[a-z]{2}(?:-[A-Z]{2})?(?:;q=[\d.]+)?)+|"
                             r"[\w.-]+/[\w.-]+(?:\s*\([^)]*\))?)(?:[,;]\s*[^\s,;]+)*\Z", re.I)
HEADER_NAMES = frozenset("""
accept accept-encoding accept-language accept-charset user-agent content-type content-length
content-encoding content-language content-disposition cache-control connection host referer referrer
origin pragma x-requested-with x-forwarded-for x-forwarded-proto x-forwarded-host x-real-ip if-none-match
if-modified-since etag last-modified location vary server date expires range transfer-encoding upgrade
dnt te via warning x-frame-options strict-transport-security content-security-policy
""".split())
VOWELS = frozenset("aeiouäöüAEIOUÄÖÜ")
_ALPHA_SIZE = {"hex": 16, "digits": 10, "base64": 64, "base64url": 64, "alnum": 62, "symbols": 94,
               "unicode": 128}
_LEN_BUCKETS = (8, 12, 16, 24, 32, 48, 64, 128)


def length_bucket(n: int) -> int:
    for i, b in enumerate(_LEN_BUCKETS):
        if n < b:
            return i
    return len(_LEN_BUCKETS)


def registrable(host: str) -> str:
    """Registrable domain: last two labels, three for ccTLD second levels like co.uk."""
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "net", "ac", "gov",
                                                                       "edu", "or", "ne", "go", "gv"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def valid_tld(host: str) -> bool:
    tld = host.rsplit(".", 1)[-1].lower()
    return tld in wordlist("tlds")


def looks_like_filename(host: str) -> bool:
    labels = host.lower().split(".")
    return labels[-1] in _CODE_FILE_EXT or (len(labels) >= 2 and labels[-2] in _CODE_FILE_EXT
                                            and labels[-1] in ("gz", "bz2", "xz", "zip", "map", "lock"))


def is_sequence(s: str) -> bool:
    """Monotone runs (abcdef, 123456, fedcba) or hex byte counters (000102030405)."""
    n = len(s)
    if n < 6:
        return False
    d = [ord(s[i + 1]) - ord(s[i]) for i in range(min(n, 256) - 1)]
    if sum(1 for x in d if x in (1, -1)) >= 0.8 * len(d) and len(set(d)) <= 3:
        return True
    if n >= 16 and max(d.count(1), d.count(-1)) >= 0.85 * len(d):
        return True                      # an alphabet listing: A..Z a..z 0..9 +/
    if n >= 8 and n % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s[:256]):
        try:
            b = bytes.fromhex(s[:256])
        except ValueError:
            return False
        steps = [(b[i + 1] - b[i]) % 256 for i in range(len(b) - 1)]
        if steps and sum(1 for x in steps if x in (1, 255, 0)) >= 0.9 * len(steps) and len(set(steps)) <= 2:
            return True
        if len(steps) >= 7 and max(steps.count(x) for x in set(steps)) >= 0.9 * len(steps):
            return True                  # 112233445566778899aabbcc...: bytes with a constant step
        run = 0
        while run < len(steps) and steps[run] == 1:
            run += 1
        if run >= 15 and run >= 0.4 * len(steps):
            return True                  # 000102...0f followed by more bytes: a test-vector key, not a secret
    return False


def smallest_period(s: str, max_p: int = 16) -> int:
    n = len(s)
    for p in range(1, min(max_p, n // 2) + 1):
        unit = s[:p]
        if (unit * (n // p + 1))[:n] == s:
            return p
    return 0


def low_complexity(s: str) -> bool:
    if len(s) < 4:
        return False
    if len(set(s)) < 4 and len(s) >= 6:
        return True
    if len(set(s)) < 3:
        return True
    p = smallest_period(s[:MAX_ANALYSE])
    if p and p <= 8 and len(s) >= 2 * p and len(s) >= 6:
        return True
    return is_sequence(s)


_RUN = re.compile(r"[A-Za-zÄÖÜäöüß]+")


TECH_WORDS = frozenset("""
postgresql postgres mysql mariadb sqlite nginx redis kafka json yaml toml xml html http https utf8 ascii
sha256 sha512 md5 bcrypt scrypt argon2 pbkdf2 hmac jwt oauth oauth2 saml ldap smtp imap ssh ssl tls x509 pkcs
pgp gpg rsa ecdsa ed25519 dsa aes gcm cbc ctr chacha poly1305 base64 uuid csv tsv pdf png jpg svg gzip zlib
brotli tcp udp dns cdn api sdk cli gui url uri ipv4 ipv6 localhost webpack babel eslint npm pip yarn maven
gradle docker kubectl helm terraform ansible jenkins github gitlab bitbucket mongodb dynamodb cassandra
elasticsearch kibana grafana prometheus strftime strptime sprintf printf println stdout stderr stdin
struct malloc calloc realloc xmlns charset varchar nvarchar bigint tinyint smallint sysctl chmod chown
cflags cppflags cxxflags ldflags libstdcxx libcxx stdlib msvc gcc clang cmake
""".split())


@lru_cache(maxsize=200000)
def _is_word(w: str) -> bool:
    if len(w) < 3:
        return False
    words = wordlist("common_words")
    if w in words or w in TECH_WORDS:
        return True
    if len(w) > 24:
        return False
    for i in range(3, len(w) - 2):             # compound of two words (Hafen+urlaub, water+fall)
        if w[:i] in words and w[i:] in words:
            return True
    for suf in ("s", "es", "ed", "d", "ing", "er", "ers", "ly", "ion", "ions"):
        if w.endswith(suf) and len(w) - len(suf) >= 3:
            base = w[:-len(suf)]
            if base in words or (base + "e") in words:
                return True
    return False


def dictionary_share(s: str) -> tuple[float, int, int]:
    """-> (share of letters inside dictionary words, number of words >= 4 letters, number of runs)."""
    s = s[:512]
    letters = 0
    covered = 0
    long_words = 0
    runs = 0
    for m in _RUN.finditer(s):
        run = m.group(0)
        parts = _CAMEL.findall(run) or [run]
        for p in parts:
            pl = p.lower()
            letters += len(pl)
            runs += 1
            if _is_word(pl):
                covered += len(pl)
                if len(pl) >= 4:
                    long_words += 1
    return (covered / letters if letters else 0.0), long_words, runs


# Consonant pairs that occur inside ordinary English / German words and common tech terms (hand-chosen).
_OK_CC = frozenset("""
bl br ch ck cl cr ct dr fl fr ft gh gl gn gr gs ht kl kn kr ks lb lc ld lf lg lk ll lm ln lp ls lt lv lz
mb mm mn mp ms nc nd nf ng nk nl nn ns nt nv nz ph pl pp pr ps pt rb rc rd rf rg rh rk rl rm rn rp rr rs rt rv rw
rz sc sh sk sl sm sn sp ss st sw sz th tl tm tn tr ts tt tw tz wh wl wn wr ws xt xp xc bb cc dd ff gg zz dg ds dl
dm dn fs gm hl hm hn hr hs hw kt mf mt nb nh nr pf pn sf sq tch bs bt cs dw gd lw nx
""".split())
_SOFT_V = frozenset("aeiouy")


def _noise_pairs(w: str) -> int:
    """Adjacent letter pairs that do not occur in ordinary words: q without u, odd consonant pairs, ii/uu/yy."""
    bad = 0
    for a, b in zip(w, w[1:]):
        if a == "q" and b != "u":
            bad += 1
        elif a in _SOFT_V and b in _SOFT_V:
            if a == b and a in "iuy":
                bad += 1
        elif a not in _SOFT_V and b not in _SOFT_V and a + b not in _OK_CC:
            bad += 1
    return bad


def compound_cover(v: str) -> float:
    """Share of the ASCII letters of v (per camel / letter run) covered by dictionary or tech words of >= 3
    letters, found by segmentation (reportqueue -> report + queue). Random strings almost never reach 0.7."""
    words = wordlist("common_words")
    total = covered = 0
    for m in re.finditer(r"[A-Za-z]+", v[:256]):
        for p in _CAMEL.findall(m.group(0)) or [m.group(0)]:
            total += len(p)
            if len(p) < 3:
                continue
            w = p.lower()
            n = len(w)
            best = [0] * (n + 1)
            for i in range(n):
                if best[i] > best[i + 1]:
                    best[i + 1] = best[i]
                for j in range(i + 3, min(n, i + 16) + 1):
                    s = w[i:j]
                    if (s in words or s in TECH_WORDS) and best[i] + j - i > best[j]:
                        best[j] = best[i] + j - i
            covered += best[n]
    return covered / total if total else 0.0


def letter_noise(v: str) -> bool:
    """Letters that look drawn at random (an obfuscated password such as 'qvorlimbkatex'): several adjacent
    pairs that ordinary words do not have, and no dictionary segmentation. Vowel ratio alone misses these."""
    runs = [m.group(0).lower() for m in re.finditer(r"[A-Za-z]+", v[:256])]
    letters = sum(len(r) for r in runs)
    if letters < 6:
        return False
    bad = sum(_noise_pairs(r) for r in runs)
    pairs = sum(max(0, len(r) - 1) for r in runs)
    return bad >= 2 and bad / max(1, pairs) >= 0.18 and compound_cover(v) < 0.6


def vowel_ratio(s: str) -> float:
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if c in VOWELS) / len(letters)


def is_hostname(v: str) -> bool:
    return bool(RE_HOSTNAME.match(v)) and valid_tld(v) and not looks_like_filename(v)


def parse_ip(v: str):
    """-> (ip_address | ip_network | None, port). Accepts IPv4[/n][:port], IPv6[/n], [IPv6]:port."""
    m = RE_IPV4.match(v)
    if m:
        if any(int(g) > 255 for g in m.groups()[:4]):
            return None, None
        if any(len(g) > 1 and g[0] == "0" for g in m.groups()[:4]):
            return None, None
        try:
            if m.group(5) is not None:
                return ipaddress.ip_network(f"{'.'.join(m.groups()[:4])}/{m.group(5)}", strict=False), m.group(6)
            return ipaddress.ip_address(".".join(m.groups()[:4])), m.group(6)
        except ValueError:
            return None, None
    if ":" in v and len(v) <= 60 and v.count(":") >= 2:
        s = v.strip("[]")
        try:
            if "/" in s:
                return ipaddress.ip_network(s, strict=False), None
            return ipaddress.ip_address(s), None
        except ValueError:
            return None, None
    return None, None


def is_path(v: str) -> bool:
    if len(v) > 512 or " " in v.strip() and not v.startswith(("/", "~", "C:", "c:")):
        return False
    if RE_PATH.match(v) and ("/" in v or "\\" in v):
        segs = [x for x in re.split(r"[\\/]", v) if x]
        if not segs:
            return True
        # random base64 that happens to contain '/' is not a path
        if any(len(x) > 48 for x in segs):
            return False
        if v.startswith(("/", "~/", "./", "../")) or re.match(r"[A-Za-z]:\\", v):
            return not ("+" in v or v.endswith("="))
        return False
    m = RE_FILE_REF.fullmatch(v) or RE_FILE_NAME.fullmatch(v)
    if m and m.group(1).lower() in _CODE_FILE_EXT:
        return True
    if RE_REL_PATH.match(v):
        segs = v.strip("/").split("/")
        return all(re.fullmatch(r"[a-z0-9._-]{1,40}", x) for x in segs) or all(
            dictionary_share(x)[0] >= 0.5 or len(x) <= 3 for x in segs)
    return False


RE_VERSION_RANGE = re.compile(r"[\^~<>=*xX\d.|\s,-]{3,80}|(?:npm:|workspace:)[\w@/.^~-]+")
RE_IBAN_SHAPE = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}")


def iban_valid(s: str) -> bool:
    s = re.sub(r"[\s-]", "", s).upper()
    if not RE_IBAN_SHAPE.fullmatch(s):
        return False
    try:
        return int("".join(str(int(ch, 36)) for ch in s[4:] + s[:4])) % 97 == 1
    except ValueError:
        return False


def shape_of(v: str) -> str:
    """Coarse shape of a whole value."""
    if not v:
        return "empty"
    if RE_URL.match(v):
        return "url"
    if RE_EMAIL.match(v):
        return "email"
    ip, _ = parse_ip(v)
    if ip is not None:
        return "cidr" if isinstance(ip, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else "ip"
    if RE_UUID.match(v):
        return "uuid"
    if RE_IBAN_SHAPE.fullmatch(v.replace(" ", "")) and iban_valid(v):
        return "iban"
    if RE_DATE.match(v):
        return "date"
    if RE_NUMBER.match(v):
        return "number"
    if RE_SEMVER.match(v) or (RE_VERSION_RANGE.fullmatch(v) and re.search(r"\d\.\d", v)):
        return "version"
    if RE_ULID.match(v) and any(c.isdigit() for c in v) and any(c.isalpha() for c in v):
        return "ulid"
    if RE_ENVNAME.match(v):
        return "envname"
    if is_hostname(v):
        return "host"
    if ":" in v and v.count(":") == 1:
        h, _, port = v.partition(":")
        if port.isdigit() and len(port) <= 5 and is_hostname(h):
            return "host"
    if RE_MIME.match(v):
        return "mime"
    if RE_HEADER_NAME.match(v) and len(v) <= 64:
        return "header"
    if RE_IMAGE_REF.match(v):
        return "image_ref"
    if is_path(v):
        return "path"
    if RE_FUNCCALL.match(v) and "(" in v:
        return "funccall"
    return "other"


def rel_entropy(v: str, alpha: str) -> float:
    n = len(v)
    if n < 2:
        return 0.0
    size = _ALPHA_SIZE.get(alpha, 64)
    mx = math.log2(min(n, size))
    return entropy(v[:MAX_ANALYSE]) / mx if mx > 0 else 0.0


_CODE_CHARS = frozenset("()[]{}<>\"'`\\’‘“”")
RE_KV_PAIR = re.compile(r"[A-Za-z_][\w.-]{0,30}=[^=]")
RE_DOTTED_IDENT = re.compile(r"[A-Za-z_$][\w$]{0,40}(?:(?:\.|::|->|#)[A-Za-z_$][\w$]{0,40})+")
_SEG_SPLIT = re.compile(r"[-_.:/@=]+")
# one part of a label: a name in one case, a number, at most a revision suffix (curve160r1, group3072, AES256)
_RE_NAME_NUMBER = re.compile(r"(?:[a-z]{2,12}|[A-Z]{2,12}|[A-Z][a-z]{1,11})\d{1,5}(?:[A-Za-z]\d{0,2})?")


RE_CODE_SYNTAX = re.compile(r"::|=>|->|\w\(|\)\.|\$\{|\{\{|\]\.|\w\[\w|\w\.\w+\(|</?[a-zA-Z][\w-]*[ >/]|^//|\*\*"
                            r"|\\[0nrt]|(?:^|\s)\$[A-Za-z_]\w*|^[(\[]\w|\b(?:self|this)\.\w")
RE_CODE_SYNTAX_STRONG = re.compile(r"::\w|=>|->\w|\$\{|\{\{|\w\.\w+\(|\b(?:self|this)\.\w|^[(\[][A-Za-z_]"
                                   r"|\$?\b[A-Za-z_]\w*\([A-Za-z_][\w.]*\)|^[!?][A-Za-z_]\w*\Z")
RE_IMAGE_REF = re.compile(r"[\w.-]+(?::\d{2,5})?/[\w./-]+(?::[\w.-]+|@sha256:[0-9a-f]{16,})\Z")


def code_like(v: str) -> bool:
    """Code fragments, markup and key=value pairs: never key material as a whole."""
    return (any(ch in _CODE_CHARS for ch in v[:512]) or "://" in v or "](" in v or "//" in v
            or bool(RE_KV_PAIR.match(v)) or v.endswith((":", ",", ";")) or (v.endswith("-") and v[-2:-1].isalnum())
            or (v.endswith("=") and ("." in v or "-" in v or "_" in v) and not v.endswith("=="))
            or (v.startswith(("*", "#", "@", "$")) and len(v) > 1 and not v[1:2].isalnum())
            or (v.startswith("@") and v[1:].replace(".", "").isidentifier()) or v.startswith("--")
            or (v[:1] in "-$" and v[1:2].isalpha()))


def code_syntax(v: str, strong: bool = False) -> bool:
    """Call syntax, scope operators, templates or markup inside a literal (strong: unambiguous only)."""
    return bool((RE_CODE_SYNTAX_STRONG if strong else RE_CODE_SYNTAX).search(v[:512]))


def wordlike_share(v: str) -> float:
    """Share of letters in CamelCase parts that read like words (Capital + >= 3 lowercase, with vowels) or
    in dictionary parts. Random mixed-case strings rarely contain long capitalised runs."""
    letters = 0
    wordy = 0
    for m in _RUN.finditer(v[:512]):
        for p in _CAMEL.findall(m.group(0)) or [m.group(0)]:
            letters += len(p)
            if len(p) >= 4 and p[0].isupper() and p[1:].islower():
                vr = sum(1 for ch in p.lower() if ch in VOWELS or ch == "y") / len(p)
                if 0.25 <= vr <= 0.7:
                    wordy += len(p)
            elif len(p) >= 4 and _is_word(p.lower()):
                wordy += len(p)
    return wordy / letters if letters else 0.0


def is_random(v: str, f: dict | None = None) -> bool:
    """Value looks like generated key material (entropy + form), not like text, code or structure."""
    n = len(v)
    if n < 8 or n > MAX_ANALYSE * 4:
        return False
    if any(c.isspace() for c in v) or code_like(v):
        return False
    if f is None:
        f = {}
    alpha = f.get("alpha") or alphabet_class(v)
    shape = f.get("shape") or shape_of(v)
    if shape in ("url", "email", "ip", "cidr", "date", "number", "version", "envname", "host", "mime",
                 "path", "funccall", "uuid", "header", "image_ref"):
        return False
    if low_complexity(v):
        return False
    ent = f.get("ent_rel")
    if ent is None:
        ent = rel_entropy(v, alpha)
    if alpha == "digits":
        return n >= 20 and ent >= 0.85
    if alpha == "hex":
        has_d = any(c.isdigit() for c in v)
        has_a = any(c.isalpha() for c in v)
        return n >= 16 and ent >= 0.7 and has_d and has_a
    share = f.get("dict_share")
    if share is None:
        share = dictionary_share(v)[0]
    if share >= 0.6:
        return False
    segs = [s for s in _SEG_SPLIT.split(v) if s]
    if len(segs) >= 2 and all(len(s) <= 7 or s.isdigit() or _is_word(s.lower()) or wordlike_share(s) >= 0.5
                              or (s.isalpha() and (s.isupper() or s.islower()) and not gibberish(s))
                              or _RE_NAME_NUMBER.fullmatch(s)
                              for s in segs):
        return False                     # ubuntu-18.04, 6-4-stable, ca.crt.sha256, ERR_LIB_CONTEXT:104:name,
                                         # group3072-7 (a name with a size, then a counter)
    if segs and all(s.isalpha() for s in segs):
        # letters only: random only when it does not read like words at all (single-case: long ones)
        joined = "".join(segs)
        if not joined.isascii():
            return False                 # words of other languages
        if (joined.islower() or joined.isupper()) and len(joined) < 12:
            return False
        if all(re.fullmatch(r"[A-Z]?[a-z]+", s) for s in segs):
            return False                 # Capitalised words

        return share == 0.0 and gibberish(joined)
    alnum = sum(ch.isalnum() for ch in v)
    if "_" in v and v.lower() == v and len(segs) >= 3 and sum(ch.isalpha() for ch in v) >= 0.8 * alnum:
        return False                     # snake_case_identifier_with_20_digits
    if wordlike_share(v) >= 0.5:
        return False
    if sum(ch.isalpha() for ch in v) >= 8 and sum(ch.isdigit() for ch in v) <= 6 and compound_cover(v) >= 0.7:
        return False                     # reportqueue2024, ledgerAccountLoader2: words plus a counter
    if RE_DOTTED_IDENT.fullmatch(v) and sum(ch.isdigit() for ch in v) <= 0.2 * n and all(
            len(s) <= 30 for s in segs):
        return False
    classes = char_classes(v)
    if alpha in ("base64", "base64url", "alnum", "symbols"):
        sym = sum(1 for c in v if not c.isalnum()) / n
        if alpha == "symbols" and sym > 0.3:
            return False
        if alpha == "symbols" and RE_REGEX_LIKE.search(v[:512]):
            return False
        has_digit = any(c.isdigit() for c in v)
        mixed = any(c.isupper() for c in v) and any(c.islower() for c in v)
        if n >= 12 and ent >= 0.68 and (has_digit or mixed) and classes >= 2:
            return share < 0.3
        if n >= 10 and classes >= 3 and ent >= 0.75 and share < 0.3:
            return True
        return False
    return False


RE_WORD_SUFFIX = re.compile(r"(?:ed|ing|ion|ions|ly|ally|er|ers|or|ors|al|ic|ics|ive|ous|ment|ness|able|ible"
                            r"|ted|ify|ize|ise|ity|ure|ism|ist|ung|keit|heit|lich|isch)$")


def _gibberish_part(p: str) -> bool:
    low = p.lower()
    letters = len(low)
    vowels = sum(1 for i, ch in enumerate(low) if ch in VOWELS or (ch == "y" and i and low[i - 1] not in VOWELS))
    run = best = 0
    for ch in low:
        if ch not in VOWELS and ch != "y":
            run += 1
            best = max(best, run)
        else:
            run = 0
    vr = vowels / letters
    if RE_WORD_SUFFIX.search(low):
        return vr < 0.12
    return vr < 0.23 or (best >= 5 and vr < 0.25)


def gibberish(v: str) -> bool:
    """Letters that do not read like words: every camel / segment part has few vowels or long consonant
    runs. Word-like parts (diffStrategy, down-stream) keep the whole value readable."""
    if len(v) < 6:
        return False
    parts = [p for m in _RUN.finditer(v[:512]) for p in (_CAMEL.findall(m.group(0)) or [m.group(0)])
             if len(p) >= 4]
    if not parts or sum(len(p) for p in parts) < 6:
        return False
    return all(_gibberish_part(p) for p in parts)


def pw_shape(v: str, shape: str = "") -> bool:
    """Password-like form: 6..64 chars, no whitespace, mixes classes."""
    n = len(v)
    if n < 6 or n > 64 or any(c.isspace() for c in v):
        return False
    shape = shape or shape_of(v)
    if shape not in ("other", "ulid"):
        return False
    classes = char_classes(v)
    has_alpha = any(c.isalpha() for c in v)
    has_digit = any(c.isdigit() for c in v)
    return classes >= 3 or (has_alpha and has_digit and not v.isdigit())


# ----------------------------------------------------------------------------------------------------------
# decoding
# ----------------------------------------------------------------------------------------------------------

def _printable(b: bytes) -> str | None:
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not t:
        return None
    ok = sum(1 for c in t if c.isprintable() or c in "\t\n\r")
    return t if ok >= 0.95 * len(t) and not any(ord(c) < 9 for c in t) else None


def try_decode(v: str, alpha: str) -> tuple[str, str]:
    """Own decoding attempt for literals the decoder chain did not touch: base64 / base64url / hex."""
    n = len(v)
    if n < 8 or n > 2048:
        return "", ""
    if alpha == "hex" and n % 2 == 0:
        try:
            t = _printable(bytes.fromhex(v))
        except ValueError:
            t = None
        if t and len(t) >= 4:
            return t, "hex"
        return "", ""
    if alpha in ("base64", "base64url", "alnum", "hex"):
        s = v.rstrip("=")
        if len(s) % 4 == 1:
            return "", ""
        pad = s + "=" * (-len(s) % 4)
        try:
            raw = base64.b64decode(pad.replace("-", "+").replace("_", "/"), validate=True)
        except (binascii.Error, ValueError):
            return "", ""
        t = _printable(raw)
        if t and len(t) >= 4:
            return t, ("b64url" if alpha == "base64url" else "b64")
    return "", ""


def classify_decoded(d: str) -> str:
    """Class of a decoded text: userpass, token, random, cursor, json_header, json, mime, header, url,
    path, sentence, identifier, version, date, text."""
    s = d.strip()
    if not s:
        return ""
    if len(s) > 4096:
        s = s[:4096]
    if "-----BEGIN" in s[:200] and "PRIVATE KEY-----" in s[:200]:
        return "private_key"           # a whole PEM key stored encoded (kubeconfig client-key-data, tls.key)
    if s.startswith("{") and ('"alg"' in s or '"typ"' in s or "'alg'" in s):
        return "json_header"
    if s[:1] in "{[" and s[-1:] in "}]":
        return _json_class(s)
    if RE_MIME.match(s):
        return "mime"
    if RE_URL.match(s) and "@" not in s.split("://", 1)[1].split("/", 1)[0]:
        return "url"
    if RE_URL.match(s):
        return "userpass"
    if RE_SEMVER.match(s):
        return "version"
    if RE_DATE.match(s):
        return "date"
    if RE_CURSOR.match(s):
        return "cursor"
    m = RE_USERPASS.match(s)
    if m:
        left, right = m.group(1), m.group(2)
        if left.lower() in HEADER_NAMES or left.lower().startswith("x-"):
            return "header"
        if right.isdigit() and len(right) <= 5:
            return "text"           # host:port
        if right.startswith("//"):
            return "url"
        return "userpass"
    if RE_TOKEN.match(s) or RE_TOKEN_PREFIX.match(s):
        return "token"
    if is_path(s):
        return "path"
    if len(s) <= 120 and RE_HEADER_VALUE.match(s):
        return "header"
    if " " in s:
        share, lw, runs = dictionary_share(s)
        if runs >= 2 and (share >= 0.4 or lw >= 2):
            return "sentence"
    if is_random(s):
        return "random"
    if re.fullmatch(r"[A-Za-z][\w.-]*", s):
        share, _, _ = dictionary_share(s)
        if share >= 0.5:
            return "identifier"
    if not pw_shape(s) and len(s) <= 256:
        return "plain"                 # readable text without password form; still grey under a cred name
    return "text"


def _json_class(s: str) -> str:
    """json_plain when no key names a credential and no string leaf looks like key material."""
    import json
    try:
        obj = json.loads(s)
    except ValueError:
        return "json"
    stack, n = [obj], 0
    while stack and n < 200:
        x = stack.pop()
        n += 1
        if isinstance(x, dict):
            for k, val in x.items():
                if ident_semantics(str(k))[0] in ("cred_strong", "cred_weak"):
                    return "json"
                stack.append(val)
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, str) and (is_random(x) or RE_TOKEN.match(x) or RE_USERPASS.match(x)
                                     and not RE_URL.match(x)):
            return "json"
    return "json_plain"


HARMLESS_DECODED = frozenset({"json_header", "json_plain", "mime", "header", "url", "path", "sentence",
                              "identifier", "version", "date", "cursor"})


# ----------------------------------------------------------------------------------------------------------
# repo statistics
# ----------------------------------------------------------------------------------------------------------

# A private key in any usual encoding has at least 32 characters (128 bit as hex; 256 bit as base64 has 43). A
# shorter value in a field named like an asymmetric key is the NAME of a key (rules._key_reference).
ASYM_KEY_MIN = 32
RE_ASYM_KEY_IDENT = re.compile(r"(?i)(?:priv(?:ate)?|peer)[_-]?(?:pub(?:lic)?[_-]?)?key")


class RepoStats:
    """Frequencies over all candidates of a repo (spec 8.2 'Datei-Kontext')."""

    def __init__(self, cands, files):
        self.places: dict[str, set] = defaultdict(set)
        self.ident_count: Counter = Counter()
        self.cred_values: set[str] = set()
        self.files = files
        self._hash_ctx: dict[str, bool] = {}
        for c in cands:
            p = self.places[c.value]
            if len(p) <= 21:
                p.add((c.file, c.line))
            if c.identifier:
                self.ident_count[c.identifier] += 1
                win = window_of(c)
                cls = ident_semantics(recover_identifier(c.identifier, win))[0]
                if cls in ("cred_strong", "cred_weak") and not (
                        len(c.value) < ASYM_KEY_MIN and RE_ASYM_KEY_IDENT.search(c.identifier)):
                    self.cred_values.add(c.value)     # not the NAME of a key (see rules._key_reference)

    def file_hash_context(self, rel: str) -> bool:
        if rel not in self._hash_ctx:
            fi = self.files.get(rel)
            flag = False
            if fi is not None and not fi.binary:
                t = fi.text[:2_000_000].lower()
                flag = any(w in t for w in ("sha256", "sha512", "sha1", "digest", "checksum", "integrity",
                                            "commit", "md5", "fingerprint", "revision"))
            self._hash_ctx[rel] = flag
        return self._hash_ctx[rel]


RE_ASSIGN_TAIL = re.compile(r"([A-Za-z_][\w.-]{0,60})[\"']?\s*(?:=>|:=|[:=])\s*[\[({]?\s*[\"'`]?\s*\Z")
# the only argument of a setter: ds.setPassword("..."), user.set_password('...'), SetAuthToken("...")
RE_SETTER_TAIL = re.compile(r"(?<![A-Za-z0-9$])[Ss]et_?([A-Za-z][A-Za-z0-9]{1,40})\s*\(\s*[\"'`]\Z")
RE_SETTER_CLOSE = re.compile(r"[\"'`]\s*\)")


def window_of(c) -> str:
    lt = c.line_text or ""
    if len(lt) <= 2 * WINDOW + len(c.value):
        return lt
    col = max(0, (c.col or 1) - 1)
    return lt[max(0, col - WINDOW): col + len(c.value) + WINDOW]


def window_split(c) -> tuple[str, str]:
    """(text left of the value, text right of the value) inside the line window."""
    lt = c.line_text or ""
    col = max(0, (c.col or 1) - 1)
    if lt[col:col + len(c.value)] != c.value:
        i = lt.find(c.value)
        if i < 0:
            return lt[-WINDOW:], ""
        col = i
    return lt[max(0, col - WINDOW): col], lt[col + len(c.value): col + len(c.value) + WINDOW]


# ----------------------------------------------------------------------------------------------------------
# the feature record
# ----------------------------------------------------------------------------------------------------------

def compute(c, fi, stats: RepoStats | None = None) -> dict:
    v = c.value
    va = v[:MAX_ANALYSE]
    n = len(v)
    win = window_of(c)
    left, right = window_split(c)
    ident = c.identifier or (c.key_path.rsplit(".", 1)[-1].lower() if c.key_path else "")
    recovered = False
    if not ident and c.syntax_role not in ("comment", "prose"):
        m = RE_ASSIGN_TAIL.search(left[-80:])
        if m:
            ident, recovered = m.group(1).lower(), True
        else:
            # a setter call assigns its only argument to the field it names; bound only for credential fields,
            # so the many setName("...") calls keep the features of an anonymous literal
            m = RE_SETTER_TAIL.search(left[-80:])
            if m and RE_SETTER_CLOSE.match(right) and ident_semantics(m.group(1))[0] == "cred_strong":
                ident, recovered = m.group(1).lower(), True
    orig_ident = recover_identifier(ident, win)
    sem, base_cred, words = ident_semantics(orig_ident)
    alpha = alphabet_class(va)
    shape = shape_of(v) if n <= 4096 else "long"
    ent = entropy(va)
    erel = rel_entropy(va, alpha)
    share, long_words, runs = dictionary_share(va)
    f = {
        "len": n, "alpha": alpha, "classes": char_classes(va), "entropy": ent, "ent_rel": erel,
        "shape": shape, "dict_share": share, "dict_words": long_words, "runs": runs,
        "low_complexity": low_complexity(va), "ident": ident, "ident_orig": orig_ident, "sem": sem,
        "ident_recovered": recovered,
        "base_cred": base_cred, "ident_words": list(words),
        "spaces": sum(1 for ch in va if ch == " "),
        "fmt": getattr(fi, "fmt", "text") if fi else "text",
        "role": getattr(fi, "role", "source") if fi else "source",
        "testvector": bool(getattr(fi, "testvector", False)) if fi else False,
        "minified": bool(getattr(fi, "minified", False)) if fi else False,
        "left": left[-80:], "right": right[:80],
    }
    f["random"] = is_random(v, f)
    f["pw_shape"] = pw_shape(v, shape)
    f["gibberish"] = (n >= 6 and share == 0.0 and sum(ch.isalpha() for ch in va) >= 6
                      and not any(ch.isspace() for ch in va) and not code_like(va) and gibberish(v))
    # only the bare lower-case-letters(+digits) shape: punctuation, capitals or camel case mean names and ids
    f["noisy"] = (7 <= n <= 40 and re.fullmatch(r"[a-z]{7,}[0-9]{0,4}", v) is not None and letter_noise(v))
    dec, enc = c.decoded, c.encoding
    f["joined"] = ""
    if dec and not enc:            # a split's reassembled value, not a decoding
        f["joined"], dec = dec, ""
    if not dec and n >= 8 and alpha in ("base64", "base64url", "hex", "alnum") and shape == "other":
        dec, enc = try_decode(v, alpha)
        f["own_decode"] = bool(dec)
    f["decoded"] = dec
    f["decoded_enc"] = enc
    f["decoded_class"] = classify_decoded(dec) if dec else ""
    if stats is not None:
        f["value_places"] = len(stats.places.get(v, ()))
        f["ident_count"] = stats.ident_count.get(c.identifier, 0) if c.identifier else 0
        f["value_under_cred"] = v in stats.cred_values
        f["file_hash_ctx"] = stats.file_hash_context(c.file)
    return f
