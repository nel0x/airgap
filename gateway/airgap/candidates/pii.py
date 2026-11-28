"""G11: PII candidates (e-mail incl. obfuscated forms, phone, IBAN, payment cards, postal address, person names).

Generators propose; rules decide whether a role mailbox, a fictional number or a placeholder name is harmless.
Kinds: email, phone, iban, address, person (payment cards use kind "generic": KINDS has no card kind).
"""
from __future__ import annotations

import re
import unicodedata

from .. import data
from ..model import Candidate, FileInfo, Token
from .net import PSEUDO_TLDS, _shell_gaps, make_candidate

# ---------------------------------------------------------------------------------------------- e-mail

_WORD = r"[A-Za-z0-9_][A-Za-z0-9_+%\-]{0,63}"
_LABEL = r"[A-Za-z0-9][A-Za-z0-9\-]{0,62}"
_OBF_OPEN = r"[\[\(\{<]"
_OBF_CLOSE = r"[\]\)\}>]"
_DOT = rf"(?:[ \t]*{_OBF_OPEN}[ \t]*dot[ \t]*{_OBF_CLOSE}[ \t]*|\.)"
_AT = rf"(?:@|[ \t]*{_OBF_OPEN}[ \t]*at[ \t]*{_OBF_CLOSE}[ \t]*)"
_EMAIL = re.compile(rf"(?<![\w.%+\-])({_WORD}(?:{_DOT}{_WORD}){{0,6}}){_AT}({_LABEL}(?:{_DOT}{_LABEL}){{1,8}})",
                    re.I)
_DOT_SPLIT = re.compile(rf"[ \t]*{_OBF_OPEN}[ \t]*dot[ \t]*{_OBF_CLOSE}[ \t]*|\.", re.I)
_URL_RUN_STOP = re.compile(r"[/?#=]")


def _email_spans(text: str, out: dict) -> None:
    if "@" not in text and "[" not in text and "(" not in text and "{" not in text and "<" not in text:
        return
    for m in _EMAIL.finditer(text):
        s, e = m.start(), m.end()
        dom = m.group(2)
        labels = [l for l in _DOT_SPLIT.split(dom) if l]
        # trim trailing labels that are not part of a domain with a valid TLD
        while len(labels) >= 2 and labels[-1].lower() not in _TLDS and labels[-1].lower() not in PSEUDO_TLDS:
            cut = dom.rfind(labels[-1])
            dom = dom[:cut].rstrip(" \t.")
            dom = re.sub(rf"{_OBF_OPEN}[ \t]*dot[ \t]*{_OBF_CLOSE}$", "", dom, flags=re.I).rstrip(" \t.")
            e = m.start(2) + len(dom)
            labels = [l for l in _DOT_SPLIT.split(dom) if l]
        if len(labels) < 2 or (labels[-1].lower() not in _TLDS and labels[-1].lower() not in PSEUDO_TLDS):
            continue
        if labels[-1].isdigit() or not any(c.isalpha() for c in labels[-1]):
            continue
        # skip userinfo of a URL authority (scheme://user:pw@host, scheme://user@host)
        run = text[max(0, s - 300):s]
        run = re.split(r"[ \t\"'`<>(]", run)[-1]
        k = run.rfind("://")
        if k >= 0 and not _URL_RUN_STOP.search(run[k + 3:]):
            continue
        out[(s, e)] = "email"


# ---------------------------------------------------------------------------------------------- phone

_PH_INTL = re.compile(r"(?<![\w+.\-/#$])\+\d{1,3}(?:[ .\-]?(?:\(\d{1,4}\)|\d{1,5})){2,6}(?!\d)")
_PH_00 = re.compile(r"(?<![\w+.\-/#$])00\d{2,3}(?:[ .\-]?(?:\(\d{1,4}\)|\d{1,5})){2,6}(?!\d)")
_PH_NAT = re.compile(r"(?<![\w+.\-/#$])(?:\(0?\d{2,5}\)|0\d{1,5})(?:[ /.\-]\d{2,9}){1,4}(?!\d)(?!\.\d)")
_PH_US = re.compile(r"(?<![\w+.\-/#$])(?:\(\d{3}\)[ ]?|\d{3}[\-. ])\d{3}[\-. ]\d{4}(?!\d)(?!\.\d)")
_DATE_LIKE = re.compile(r"^\d{1,4}[./\-]\d{1,2}[./\-]\d{1,4}$")


def _digits(s: str) -> int:
    return sum(c.isdigit() for c in s)


def _phone_spans(text: str, out: dict) -> None:
    for rx, lo, hi in ((_PH_INTL, 8, 15), (_PH_00, 10, 17)):
        if ("+" if rx is _PH_INTL else "00") not in text:
            continue
        for m in rx.finditer(text):
            v = m.group().rstrip(" .-")
            if lo <= _digits(v) <= hi:
                out[(m.start(), m.start() + len(v))] = "phone"
    for m in _PH_NAT.finditer(text):
        v = m.group().rstrip(" .-/")
        d = _digits(v)
        if 9 <= d <= 13 and not _DATE_LIKE.match(v):
            out[(m.start(), m.start() + len(v))] = "phone"
    for m in _PH_US.finditer(text):
        v = m.group()
        if not _DATE_LIKE.match(v):
            out[(m.start(), m.end())] = "phone"


# ---------------------------------------------------------------------------------------------- IBAN / card

_IBAN_LEN = dict(item.split(":") for item in (
    "AD:24 AE:23 AL:28 AT:20 AZ:28 BA:20 BE:16 BG:22 BH:22 BR:29 BY:28 CH:21 CR:22 CY:28 CZ:24 DE:22 DK:18 DO:28 "
    "EE:20 EG:29 ES:24 FI:18 FO:18 FR:27 GB:22 GE:22 GI:23 GL:18 GR:27 GT:28 HR:21 HU:28 IE:22 IL:23 IQ:23 IS:26 "
    "IT:27 JO:30 KW:30 KZ:20 LB:28 LC:32 LI:21 LT:20 LU:20 LV:21 LY:25 MC:27 MD:24 ME:22 MK:19 MR:27 MT:31 MU:30 "
    "NL:18 NO:15 PK:24 PL:28 PS:29 PT:25 QA:29 RO:24 RS:22 SA:24 SC:31 SE:24 SI:19 SK:24 SM:27 ST:25 SV:28 TL:23 "
    "TN:24 TR:26 UA:29 VA:22 VG:24 XK:20").split())
_IBAN_START = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?=[ ]?[A-Z0-9])")


def iban_valid(compact: str) -> bool:
    """mod-97 check on a compact (space-free, upper-case) IBAN."""
    if len(compact) < 15 or not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    try:
        return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1
    except ValueError:
        return False


def iban_plausible(compact: str) -> bool:
    """Well-formed IBAN without the checksum: known country, its exact length, check digits 02..98 and a
    mostly numeric BBAN. Generated or mistyped account numbers fail mod-97 but are still account numbers."""
    compact = compact.replace(" ", "").upper()
    want = int(_IBAN_LEN.get(compact[:2], 0))
    if not want or len(compact) != want or not compact.isalnum() or not compact[2:4].isdigit():
        return False
    bban = compact[4:]
    return 2 <= int(compact[2:4]) <= 98 and sum(ch.isdigit() for ch in bban) * 2 >= len(bban)


def _iban_spans(text: str, out: dict) -> None:
    for m in _IBAN_START.finditer(text):
        cc = m.group()[:2]
        want = int(_IBAN_LEN.get(cc, 0))
        if not want:
            continue
        i, n, got, end = m.start(), len(text), 0, m.start()
        while end < n and got < want:
            c = text[end]
            if c.isdigit() or ("A" <= c <= "Z"):
                got += 1
                end += 1
            elif c == " " and end + 1 < n and (text[end + 1].isdigit() or "A" <= text[end + 1] <= "Z"):
                end += 1
            else:
                break
        if got != want or (end < n and (text[end].isalnum())):
            continue
        v = text[i:end]
        if iban_valid(v.replace(" ", "")) or iban_plausible(v):
            out[(i, end)] = "iban"


_CARD = re.compile(r"(?<![\w.\-])\d{4}(?:([ \-])\d{4}){2,3}(?:\1\d{1,4})?(?![\w\-])|(?<![\w.\-])\d{13,19}(?![\w\-])")


def luhn_valid(digits: str) -> bool:
    total, alt = 0, False
    for c in reversed(digits):
        d = ord(c) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _card_prefix_ok(d: str) -> bool:
    if d[0] == "4":
        return len(d) in (13, 16, 19)
    two = int(d[:2])
    if 51 <= two <= 55 or 2221 <= int(d[:4]) <= 2720:
        return len(d) == 16
    if two in (34, 37):
        return len(d) == 15
    if d[0] == "6":
        return len(d) in (16, 17, 18, 19)
    if two in (35, 30, 36, 38, 39):
        return 14 <= len(d) <= 19
    return False


def _card_spans(text: str, out: dict) -> None:
    for m in _CARD.finditer(text):
        v = m.group()
        d = re.sub(r"\D", "", v)
        if 13 <= len(d) <= 19 and len(set(d)) >= 2 and _card_prefix_ok(d) and luhn_valid(d):
            out[(m.start(), m.end())] = "generic"


# ---------------------------------------------------------------------------------------------- addresses

_TLDS = data.load("tlds")
_STREET_TYPES = data.load("street_types")
_ATTACHED = ("straße", "strasse", "str.", "weg", "allee", "platz", "gasse", "ring", "damm", "ufer", "hof", "steig",
             "pfad", "chaussee", "markt", "berg", "graben", "promenade", "zeile", "stieg", "anger", "bogen",
             "straat", "laan", "gracht", "vej", "gade", "gatan", "gata", "vägen", "veien", "katu", "ulica", "str")
_UP = "A-ZÄÖÜÀ-ÖØ-ÞĀ-ſ"
_LO = "a-zäöüßà-öø-ÿĀ-ſ\u0300-\u036f"
_WCH = rf"[{_UP}{_LO}'’.\-]"
_NUM = r"\d{1,4}[ ]?[A-Za-z]?(?:[\-/]\d{1,4}[A-Za-z]?)?"
_ZIPCITY = (rf"(?P<zip>\d{{4,5}}|\d{{4}}[ ]?[A-Z]{{2}}|[A-Z]{{1,2}}\d[A-Z\d]?[ ]?\d[A-Z]{{2}})[ ]+"
            rf"(?P<city>[{_UP}][{_LO}'’.\-]+(?:[ \-][{_UP}][{_LO}'’.\-]+){{0,2}})")
_ADDR_A = re.compile(
    rf"(?<![\w])(?:[{_UP}][{_LO}'’.\-]+[ ]+)?[{_UP}]{_WCH}{{1,28}}?(?i:{'|'.join(re.escape(x) for x in _ATTACHED)})"
    rf"(?![{_UP}{_LO}])[ ]+{_NUM}[ ]*,?[ ]*{_ZIPCITY}")
_PARTICLE = r"(?:(?:de|del|la|le|les|des|du|di|da|do|dos|das|della|dei|van|von|der|den|zur|zum)[ ]+)"
_TYPES_FIRST = ("rue", "avenue", "boulevard", "chemin", "impasse", "quai", "place", "route", "allée", "allee",
                "calle", "avenida", "paseo", "plaza", "camino", "carretera", "carrer", "via", "viale", "piazza",
                "corso", "largo", "vicolo", "strada", "rua", "travessa", "alameda", "praça", "estrada",
                "plein", "ul.", "ulica", "utca")
_ADDR_C = re.compile(
    rf"(?<![\w])(?:\d{{1,4}}[A-Za-z]?,?[ ]+)?(?i:{'|'.join(re.escape(x) for x in _TYPES_FIRST)})[ ]+{_PARTICLE}*"
    rf"[{_UP}]{_WCH}{{1,24}}(?:[ ]+{_PARTICLE}*[{_UP}]{_WCH}{{1,24}}){{0,2}}(?:,?[ ]+{_NUM})?[ ]*,?[ ]*{_ZIPCITY}")
_TYPES_AFTER = ("street", "st", "st.", "avenue", "ave", "ave.", "road", "rd", "rd.", "lane", "ln", "drive", "dr",
                "dr.", "boulevard", "blvd", "blvd.", "court", "ct", "place", "pl", "terrace", "way", "close",
                "crescent", "square", "sq", "highway", "hwy", "parkway", "pkwy", "trail", "circle", "alley",
                "row", "mews", "gardens", "grove", "hill")
_ADDR_B = re.compile(
    rf"(?<![\w])\d{{1,5}}[A-Za-z]?[ ]+(?:[{_UP}][{_LO}'’.\-]*[ ]+){{1,3}}(?i:{'|'.join(re.escape(x) for x in _TYPES_AFTER)})"
    rf"(?![{_UP}{_LO}])\.?(?:,?[ ]*(?:Apt|Suite|Ste|Unit|Floor|Fl)\.?[ ]*\w{{1,5}})?"
    rf"(?:,[ ]*[{_UP}][{_LO}'’.\-]+(?:[ ][{_UP}][{_LO}'’.\-]+){{0,2}})?(?:,?[ ]*[A-Z]{{2}})?[ ,]*"
    rf"(?:\d{{5}}(?:-\d{{4}})?|[A-Z]{{1,2}}\d[A-Z\d]?[ ]?\d[A-Z]{{2}})(?![\w])")


# German street names whose type is a separate word (``Lindauer Str. 12``, ``Alte Weberei Weg 3``) or that start
# with a preposition (``Am Kirchberg 4``, ``An der Mühle 7``, ``Im Winkel 2``); both need number, ZIP and city
_SEP_TYPES = ("str.", "straße", "strasse", "weg", "allee", "platz", "gasse", "ring", "damm", "ufer", "steig", "pfad",
              "chaussee", "markt", "graben", "promenade")
_PREP = (r"(?:Am|An[ ]+der|An[ ]+den|Auf[ ]+der|Auf[ ]+dem|Im|In[ ]+der|In[ ]+den|Zum|Zur|Hinter[ ]+der|"
         r"Hinter[ ]+dem|Unter[ ]+den|Bei[ ]+der|Vor[ ]+dem|Alte|Alter|Altes|Neue|Neuer|Neues)")
_ADDR_D = re.compile(
    rf"(?<![\w])(?:[{_UP}][{_LO}'’.\-]+[ ]+){{1,2}}(?i:{'|'.join(re.escape(x) for x in _SEP_TYPES)})"
    rf"(?![{_UP}{_LO}])[ ]+{_NUM}[ ]*,?[ ]*{_ZIPCITY}")
_ADDR_E = re.compile(
    rf"(?<![\w]){_PREP}[ ]+[{_UP}]{_WCH}{{1,28}}(?:[ ]+[{_UP}]{_WCH}{{1,28}})?[ ]+"
    rf"\d{{1,3}}[a-z]?(?:[\-/]\d{{1,3}}[a-z]?)?[ ]*,[ ]*{_ZIPCITY}")


def _address_spans(text: str, out: dict) -> None:
    if len(text) < 12 or not any(c.isdigit() for c in text):
        return
    for rx in (_ADDR_A, _ADDR_B, _ADDR_C, _ADDR_D, _ADDR_E):
        for m in rx.finditer(text):
            out[(m.start(), m.end())] = "address"


# ---------------------------------------------------------------------------------------------- person names

_FIRST = data.load("first_names")
_LAST = data.load("last_names")
_COMMON = data.load("common_words")
_PLACE = data.load("placeholder_words")

_CAPW = rf"[{_UP}][{_LO}]+(?:['’\-][{_UP}]?[{_LO}]+)*"
_PART = r"(?:van|von|de|der|den|di|da|del|zu|zur|la|le|bin|ibn|al|ter|ten)"
_NAME_RUN = re.compile(
    rf"(?<![\w@.\-])({_CAPW})(?:[ ]+[{_UP}]\.)?(?:[ ]+{_PART}){{0,2}}[ ]+({_CAPW})(?:[ ]+(?:{_PART}[ ]+)?({_CAPW}))?(?![\w@])")
_LAST_FIRST = re.compile(rf"(?<![\w@.\-])({_CAPW}),[ ]+({_CAPW})(?![\w@])")
_TITLE = re.compile(rf"\b(?:Herr|Frau|Mr|Mrs|Ms|Dr|Prof|Hr|Fr)\.?[ ]+((?:Dr\.?[ ]+)?({_CAPW}))(?![\w@])")
_INITIAL = re.compile(rf"(?<![\w@.\-])[{_UP}]\.[ ]*({_CAPW})(?![\w@])")

NAME_KEYS_STRONG = frozenset({"owner", "contact", "author", "maintainer", "assignee", "reviewer", "manager", "oncall",
                              "customer", "recipient", "sender", "approver", "reporter", "creator", "responsible",
                              "fullname", "person", "employee", "signer", "committer", "lead", "supervisor",
                              "director", "founder", "ceo", "cto", "teacher", "student", "patient", "doctor",
                              "client", "tenant", "landlord", "buyer", "seller", "holder", "cardholder",
                              "addressee", "attendee", "organizer", "speaker", "presenter", "editor", "translator",
                              "contributor", "reviewedby", "approvedby", "createdby", "modifiedby", "updatedby",
                              "signedoffby", "pointofcontact", "poc", "escalation", "backup"})
NAME_KEYS_PART = frozenset({"firstname", "lastname", "surname", "givenname", "familyname", "forename", "vorname",
                            "nachname", "name"})
NAME_KEYS_WEAK = frozenset({"name", "user", "admin", "displayname", "display", "who", "by", "to", "cc", "from",
                            "ansprechpartner", "kontakt", "besitzer", "verantwortlich", "inhaber"})


def _norm_key(identifier: str, key_path: str) -> list[str]:
    key = identifier or key_path.rsplit(".", 1)[-1]
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return [p for p in re.split(r"[^A-Za-z0-9]+", key.lower()) if p]


def _name_words_ok(words: list[str]) -> bool:
    low = [w.lower() for w in words]
    if all(w in _COMMON and w not in _FIRST and w not in _LAST for w in low):
        return False
    return not any(w in _PLACE for w in low)


def _person_prose(text: str, out: dict) -> None:
    for m in _NAME_RUN.finditer(text):
        first, second, third = m.group(1), m.group(2), m.group(3)
        if not _in(_FIRST, first):
            continue
        words = [first, second] + ([third] if third else [])
        lo2 = second.lower()
        if lo2 in _COMMON and lo2 not in _LAST and lo2 not in _FIRST:
            continue
        end = m.end()
        if third:
            lo3 = third.lower()
            keep3 = lo2 in _FIRST or lo3 in _LAST or lo3 not in _COMMON
            if not keep3:
                end = m.start(3) - (m.end(2) - m.start(2) and 0)
                end = m.end(2)
        if not _name_words_ok(words):
            continue
        out[(m.start(), end if end else m.end())] = "person"
    for m in _LAST_FIRST.finditer(text):
        if _in(_LAST, m.group(1)) and _in(_FIRST, m.group(2)):
            out[(m.start(), m.end())] = "person"
    for m in _TITLE.finditer(text):
        w = m.group(2)
        if _in(_LAST, w) or _in(_FIRST, w):
            out[(m.start(1), m.end(1))] = "person"
    for m in _INITIAL.finditer(text):
        if _in(_LAST, m.group(1)):
            out[(m.start(), m.end())] = "person"


_TITLE_WORD = re.compile(r"(?:Dr|Prof)\.?[ ]+")
_PARTS = frozenset(_PART[3:-1].split("|"))


def _cap_word(seg: str, i: int, n: int) -> int:
    """End of a capitalised name word starting at ``i`` (letters and combining marks of any script, hyphens and
    apostrophes between letters), or -1. A capital in the middle of a word (PostgreSQL) is not a name."""
    cat = unicodedata.category
    if i >= n or cat(seg[i]) not in ("Lu", "Lt"):
        return -1
    j = i + 1
    low = 0
    after_sep = False
    while j < n:
        ch = seg[j]
        c = cat(ch)
        if c[0] == "M":
            j += 1
        elif c in ("Ll", "Lo", "Lm"):
            low += 1
            after_sep = False
            j += 1
        elif c in ("Lu", "Lt"):
            if not after_sep:
                return -1
            after_sep = False
            j += 1
        elif ch in "'’-" and not after_sep and j + 1 < n and cat(seg[j + 1])[0] in "LM":
            after_sep = True
            j += 1
        else:
            break
    return j if low >= 1 and not after_sep else -1


def _struct_name(seg: str) -> tuple[int, int] | None:
    """(start, end) of a person name at the start of ``seg`` after optional spaces: [Dr. | Prof.] Word [X.]
    [particles] up to three more words. Offsets are those of ``seg``."""
    n = len(seg)
    i = 0
    while i < n and seg[i] == " ":
        i += 1
    start = i
    tm = _TITLE_WORD.match(seg, i)
    if tm is not None:
        i = tm.end()
    end = _cap_word(seg, i, n)
    if end < 0:
        return None
    last = end
    if (m := re.compile(r"[ ]+[^\W\d_a-z]\.").match(seg, last)) is not None and seg[m.end() - 2].isupper():
        last = m.end()
    for _ in range(3):
        p = last
        parts = 0
        while parts < 2:
            pm = re.compile(r"[ ]+([a-z]+)(?=[ ])").match(seg, p)
            if pm is None or pm.group(1) not in _PARTS:
                break
            p = pm.end()
            parts += 1
        sp = p
        while sp < n and seg[sp] == " ":
            sp += 1
        if sp == p:
            break
        e = _cap_word(seg, sp, n)
        if e < 0:
            break
        last = e
    return start, last


def _fold(word: str) -> tuple[str, str]:
    """Lower-case NFC form and the accent-free form of a name word (for the first/last name lists)."""
    nfc = unicodedata.normalize("NFC", word).lower()
    plain = "".join(c for c in unicodedata.normalize("NFD", nfc) if not unicodedata.combining(c))
    return nfc, plain


def _in(words_set, word: str) -> bool:
    a, b = _fold(word)
    return a in words_set or b in words_set


def _person_structured(seg: str, identifier: str, key_path: str, out: dict) -> None:
    parts = _norm_key(identifier, key_path)
    if not parts:
        return
    joined = "".join(parts)
    strong = joined in NAME_KEYS_STRONG or any(p in NAME_KEYS_STRONG for p in parts)
    part_key = any(p in NAME_KEYS_PART and p != "name" for p in parts) or joined in NAME_KEYS_PART
    weak = any(p in NAME_KEYS_WEAK for p in parts) or "name" in parts
    if not (strong or part_key or weak):
        return
    sp = _struct_name(seg)
    if sp is None:
        return
    name_start, name_end = sp
    name = seg[name_start:name_end]
    words = name.replace(".", " ").split()
    if not words:
        return
    first = words[0].lower()
    if first.rstrip(".") in ("dr", "prof"):
        words = words[1:]
    if not words:
        return
    if len(words) == 1:
        if not part_key or len(words[0]) < 2:
            return
        if words[0].lower() in _PLACE:
            return
        out[(name_start, name_end)] = "person"
        return
    known = _in(_FIRST, words[0]) or _in(_LAST, words[-1])
    if strong or part_key:
        ok = known or _name_words_ok(words)
    else:
        ok = known
    if not ok or any(w.lower() in _PLACE for w in words):
        return
    out[(name_start, name_end)] = "person"


# ---------------------------------------------------------------------------------------------- public API

def _scan(text: str, identifier: str = "", key_path: str = "") -> list[tuple[int, int, str]]:
    if len(text) < 5:
        return []
    out: dict[tuple[int, int], str] = {}
    _email_spans(text, out)
    if any(c.isdigit() for c in text):
        _phone_spans(text, out)
        _iban_spans(text, out)
        _card_spans(text, out)
        _address_spans(text, out)
        ph = [sp for sp, k in out.items() if k == "phone"]
        for sp in ph:   # a layout match inside a longer phone match is the same number
            if any(o != sp and o[0] <= sp[0] and sp[1] <= o[1] for o in ph):
                del out[sp]
        solid = [sp for sp, k in out.items() if k in ("iban", "generic")]
        if solid:   # digit groups inside an IBAN or card are not phone numbers
            for sp in [sp for sp, k in out.items() if k == "phone"]:
                if any(a <= sp[0] and sp[1] <= b for a, b in solid):
                    del out[sp]
    if any(c.isupper() for c in text):
        _person_prose(text, out)
        if identifier or key_path:
            _person_structured(text, identifier, key_path, out)
    return sorted((s, e, k) for (s, e), k in out.items())


def scan_plain(text: str) -> list[tuple[int, int, str]]:
    """(start, end, kind) PII spans inside a plain string; offsets relative to ``text``."""
    return _scan(text)


def generate(fi: FileInfo, tokens: list[Token]) -> list[Candidate]:
    if fi.binary or fi.restricted:
        return []
    cands: dict[tuple[int, int, str], Candidate] = {}
    text = fi.text
    if fi.fmt == "shell":    # e-mail addresses in unquoted command arguments (scp user@host:path, mail -s x a@b.c)
        for a, b in _shell_gaps(text, tokens):
            if b - a < 5:
                continue
            out: dict = {}
            _email_spans(text[a:b], out)
            for (s, e), kind in out.items():
                key = (a + s, a + e, kind)
                if key not in cands:
                    c = make_candidate(fi, Token(a, b, "config_value"), a + s, a + e, kind, "G11")
                    c.syntax_role = "cli_arg"
                    cands[key] = c
    for tok in tokens:
        if tok.end - tok.start < 5:
            continue
        seg = text[tok.start:tok.end]
        for s, e, kind in _scan(seg, tok.identifier, tok.key_path):
            a, b = tok.start + s, tok.start + e
            key = (a, b, kind)
            if key not in cands:
                cands[key] = make_candidate(fi, tok, a, b, kind, "G11")
    return list(cands.values())
