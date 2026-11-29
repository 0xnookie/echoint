"""Organisation facts from imprint / legal-notice pages: legal entity, register, VAT ID, registered officers,
group membership. Imprints (DE/AT "Impressum", NL "colofon", UK "legal notice") are legally required
statements, so roles found there count as *registered* roles, unlike self-descriptions on team pages.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from echoint.core.pages import page_text, page_title, site_name

_SUFFIX = (r"(?:GmbH & Co\. KG|gGmbH|GmbH|AG|UG(?: \(haftungsbeschränkt\))?|KG|OHG|SE|e\.\s?V\.|eG|"
           r"Ltd\.?|LLC|LLP|Inc\.?|Corp\.?|plc|S\.A\.|SAS|SARL|S\.r\.l\.|B\.V\.|N\.V\.|BV|NV|ApS|AB|Oy|AS)")
LEGAL_RE = re.compile(r"(?<![\w.])((?:[A-ZÄÖÜ0-9][\w&.'\-]*\s){0,4}?[\wÄÖÜäöü][\w&.'\-]*\s" + _SUFFIX + r")(?![\w])")
_LEAD_WORDS = {"die", "der", "das", "den", "dem", "the", "wir", "von", "bei", "für", "fur", "mit", "und", "and",
               "of", "by", "at", "©", "copyright", "impressum", "imprint", "sind", "ist", "is", "are", "a", "an",
               "seitenbetreiber", "betreiber", "anbieter", "herausgeber", "inhaber", "website", "webseite"}
_GENERIC_TITLES = {"home", "startseite", "willkommen", "welcome", "index", "start", "homepage"}

IMPRINT_PATH = re.compile(r"/(?:impressum|imprint|legal[-_]?notice|legal|mentions[-_]legales|colofon|disclaimer|"
                          r"company[-_]information|about/legal|aviso[-_]legal|note[-_]legali)\b", re.I)
REGISTERED_ROLE_RE = re.compile(
    r"\b(Geschäftsführende[rn]?\s+Gesellschafter(?:in)?|Geschäftsführer(?:in|innen)?|Geschäftsführung|"
    r"Vorstandsvorsitzende[rn]?|Vorstand|Inhaber(?:in)?|Prokurist(?:in)?|Vertreten durch|Vertretungsberechtigt\w*|"
    r"Managing Directors?|Directors?|Bestuurders?|Directeur|Gérant|Amministratore)\b", re.I)
_REG_ROLE_WORDS = REGISTERED_ROLE_RE.pattern

_NAME = r"(?:(?:Dr\.|Prof\.)\s)?[A-ZÄÖÜ][a-zäöüßéèáàíóúñç'\-]+(?:\s(?:von|van|de|der|den|zu)?\s?[A-ZÄÖÜ][a-zäöüßéèáàíóúñç'\-]+){1,2}"
_OFFICERS_RE = re.compile(r"(?P<role>" + _REG_ROLE_WORDS[2:-2] + r")\s*[:\-–]?\s*(?P<names>(?:" + _NAME + r")(?:\s*(?:,|und|and|&|sowie)\s*" + _NAME + r"){0,4})")
_NOT_NAME_TOKENS = {"amtsgericht", "registergericht", "telefon", "tel", "fax", "e-mail", "email", "sitz", "handelsregister",
                    "registernummer", "ust", "umsatzsteuer", "straße", "strasse", "str", "kontakt", "anschrift",
                    "inhaltlich", "verantwortlich", "geschäftsführer", "gesellschafter", "datenschutz", "website",
                    "deutschland", "germany", "niederlande", "netherlands", "köln", "berlin", "münchen", "hamburg"}

_COURT_RE = re.compile(r"(?:Amtsgericht|Registergericht|Handelsregister(?:\s+beim)?|Registergericht:?\s*Amtsgericht)\s*:?\s*"
                       r"(?:Amtsgericht\s+)?([A-ZÄÖÜ][\wäöüß\-]+(?:\s(?:am|an der|im)\s[A-ZÄÖÜ][\wäöüß\-]+)?)")
_DE_NUM_RE = re.compile(r"\b(HRB|HRA|GnR|PR|VR|GsR)\s*:?\s*(\d{1,7}\s?[A-Z]{0,2})\b")
_KVK_RE = re.compile(r"(?:KvK|KVK|Kamer van Koophandel|Chamber of Commerce)[^0-9]{0,60}?(\d{8})\b")
_UK_RE = re.compile(r"(?:Company|Registered)\s(?:No\.?|Number|registration number|number)\s*:?\s*((?:SC|NI|OC|SO)?\d{6,8})\b", re.I)
_AT_RE = re.compile(r"\b(?:FN|Firmenbuchnummer)\s*:?\s*(\d{1,6}\s?[a-z])\b")
_VAT_RE = re.compile(r"\b(DE\s?\d{9}|ATU\d{8}|NL\d{9}B\d{2}|GB\d{9}(?:\d{3})?|CHE-?\d{3}\.\d{3}\.\d{3}|FR[0-9A-Z]{2}\d{9}|"
                     r"BE0\d{9}|LU\d{8}|IT\d{11}|ES[A-Z0-9]\d{7}[A-Z0-9]|DK\d{8}|SE\d{12}|PL\d{10})\b")
_PART_OF_RE = re.compile(r"(?:Teil der|gehört zur|gehört zu|Tochter(?:gesellschaft|unternehmen)? der|ein Unternehmen der|"
                         r"part of|a member of|a subsidiary of|member of the|onderdeel van)\s+(?:the\s+|der\s+|de\s+)?"
                         r"((?:[A-ZÄÖÜ0-9][\w&.'\-]*\s){0,4}?[\wÄÖÜäöü][\w&.'\-]*\s" + _SUFFIX + r")")


def _clean_entity(words: list[str]) -> str:
    while len(words) > 2 and (words[0].lower() in _LEAD_WORDS or words[0].isdigit()):
        words = words[1:]
    if words and words[0].lower() in _LEAD_WORDS:
        return ""
    return " ".join(words)


def legal_entities(text: str) -> dict[str, int]:
    """Legal entity names in *text* with how often each appears."""
    counts: dict[str, int] = {}
    for m in LEGAL_RE.finditer(text):
        name = _clean_entity(m.group(1).split())
        if name and len(name) <= 60:
            counts[name] = counts.get(name, 0) + 1
    return counts


def org_name(page: str, url: str, domain: str) -> str:
    """Organisation name: legal entity named on the page, og:site_name / title, else the domain label."""
    counts = legal_entities(page_text(page))
    if counts:
        return max(counts.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]
    name = site_name(page, url)
    if name and name.lower().removeprefix("www.") != domain and name.lower() not in _GENERIC_TITLES:
        return name
    title = page_title(page)
    if title and len(title) <= 40 and title.lower() not in _GENERIC_TITLES:
        return title
    return domain.split(".")[0].capitalize()


def is_imprint(url: str, text: str = "") -> bool:
    return bool(IMPRINT_PATH.search(url or "")) or bool(re.search(r"§\s*5\s*(?:TMG|DDG)|Angaben gemäß|Impressum\b", text[:4000]))


def role_type(role: str, url: str, text: str = "") -> str:
    """'registered' for legal roles stated in an imprint, else 'self-described'."""
    return "registered" if role and REGISTERED_ROLE_RE.search(role) and is_imprint(url, text) else "self-described"


@dataclass
class Imprint:
    legal_name: str = ""
    register: str = ""          # "Amtsgericht Köln HRB 126165", "KVK 12345678", "Companies House 01234567"
    register_number: str = ""
    register_court: str = ""
    jurisdiction: str = ""      # de / at / nl / gb
    vat: str = ""
    officers: list[tuple[str, str]] = field(default_factory=list)   # (name, role) - registered roles only
    part_of: list[str] = field(default_factory=list)

    def any(self) -> bool:
        return bool(self.legal_name or self.register or self.vat)


def _officers(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for m in _OFFICERS_RE.finditer(text):
        role = " ".join(m.group("role").split())
        for raw in re.split(r"\s*(?:,|\bund\b|\band\b|&|\bsowie\b)\s*", m.group("names")):
            words = raw.split()
            while words and words[-1].lower().strip(".:") in _NOT_NAME_TOKENS:
                words = words[:-1]
            name = " ".join(words)
            core = [w for w in words if w not in ("Dr.", "Prof.")]
            if len(core) >= 2 and not any(w.lower().strip(".:") in _NOT_NAME_TOKENS for w in core):
                if name not in [n for n, _ in out]:
                    out.append((name, role))
    return out[:8]


def parse_imprint(page_html: str, url: str = "") -> Imprint:
    """Legal facts stated on an imprint page. Unknown parts stay empty; nothing is guessed."""
    text = page_text(page_html)
    imp = Imprint()
    ents = legal_entities(text)
    if ents:
        imp.legal_name = max(ents.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]
    if m := _DE_NUM_RE.search(text):
        imp.register_number = f"{m.group(1)} {m.group(2).strip()}"
        court = _COURT_RE.search(text)
        imp.register_court = f"Amtsgericht {court.group(1)}" if court else ""
        imp.register = f"{imp.register_court} {imp.register_number}".strip()
        imp.jurisdiction = "de"
    elif m := _KVK_RE.search(text):
        imp.register_number, imp.register, imp.jurisdiction = m.group(1), f"KVK {m.group(1)}", "nl"
    elif m := _AT_RE.search(text):
        imp.register_number, imp.register, imp.jurisdiction = m.group(1), f"Firmenbuch FN {m.group(1)}", "at"
    elif m := _UK_RE.search(text):
        imp.register_number, imp.register, imp.jurisdiction = m.group(1), f"Companies House {m.group(1)}", "gb"
    if m := _VAT_RE.search(text):
        imp.vat = m.group(1).replace(" ", "")
        imp.jurisdiction = imp.jurisdiction or imp.vat[:2].lower().replace("ch", "ch")
    imp.officers = _officers(text)
    for m in _PART_OF_RE.finditer(text):
        name = _clean_entity(m.group(1).split())
        if name and name != imp.legal_name and name not in imp.part_of:
            imp.part_of.append(name)
    return imp


_COMPANY_TAIL = re.compile(r"\s(?:" + _SUFFIX + r")\.?$")
_TLDS_BY_SUFFIX = [
    (re.compile(r"\b(?:B\.?V\.?|N\.?V\.?)$"), ["nl", "com", "eu"]),
    (re.compile(r"\b(?:GmbH|gGmbH|AG|UG|KG|OHG|eG|e\.\s?V\.|GmbH & Co\. KG)$"), ["de", "com", "at", "ch", "eu"]),
    (re.compile(r"\b(?:Ltd\.?|plc|LLP)$"), ["co.uk", "com", "uk"]),
    (re.compile(r"\b(?:Inc\.?|LLC|Corp\.?)$"), ["com", "io", "us"]),
]


def is_company_name(value: str) -> bool:
    """'Example Partner B.V.', 'ACME GmbH' - a legal entity, not a person."""
    return bool(_COMPANY_TAIL.search(" " + " ".join(value.split())))


def domain_candidates(company: str, limit: int = 12) -> list[str]:
    """Plausible website domains for a company name, most likely first."""
    from echoint.core.names import translit

    name = " ".join(company.split())
    tlds = next((t for rx, t in _TLDS_BY_SUFFIX if rx.search(name)), ["com", "de", "nl", "eu", "net", "io"])
    core = _COMPANY_TAIL.sub("", " " + name).strip() or name
    tokens = [t for t in re.split(r"[^a-z0-9]+", translit(core).lower()) if t]
    if not tokens:
        return []
    labels = ["-".join(tokens), "".join(tokens)]
    if len(tokens) > 2:
        labels += ["-".join(tokens[:2]), "".join(tokens[:2])]
    out: list[str] = []
    for label in dict.fromkeys(labels):
        for tld in tlds:
            out.append(f"{label}.{tld}")
    return out[:limit]


def _name_on_page(company: str, text: str) -> int:
    """2 = the legal name appears, 1 = all name words appear, 0 = no."""
    from echoint.core.names import fold

    low = fold(text).lower()
    if fold(company).lower() in low:
        return 2
    core = _COMPANY_TAIL.sub("", " " + company).strip()
    words = [w for w in re.split(r"[^a-z0-9]+", fold(core).lower()) if len(w) > 1]
    return 1 if words and all(re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", low) for w in words) else 0


async def resolve_company_domain(ctx, company: str) -> tuple[str, str] | None:
    """Find the company's own website: guess domains from the name, keep one whose site names the company.

    Returns (domain, evidence). With --passive, the check reads the latest Wayback snapshot instead of the
    live site. Redirects are followed, so a brand that moved resolves to the current domain.
    """
    from urllib.parse import urlsplit

    from echoint.core.http import BROWSER_UA, SourceError

    best: tuple[int, str, str] | None = None
    for cand in domain_candidates(company):
        try:
            if not (await ctx.dns.query(cand, "A") or await ctx.dns.query(cand, "AAAA") or await ctx.dns.query(cand, "CNAME")):
                continue
        except Exception:  # noqa: BLE001 - resolver errors just skip the candidate
            continue
        url = f"https://web.archive.org/web/2030id_/https://{cand}/" if ctx.options.passive else f"https://{cand}/"
        try:
            resp = await ctx.http.get(url, headers={"User-Agent": BROWSER_UA}, timeout=15, retries=0)
        except SourceError:
            continue
        if resp.status_code != 200:
            continue
        text = page_text(resp.text[:1_500_000])
        score = _name_on_page(company, text)
        if score:
            final = cand if ctx.options.passive else (urlsplit(str(resp.url)).hostname or cand).removeprefix("www.")
            why = ("legal name" if score == 2 else "company name") + f" on https://{cand}/"
            if final != cand:
                why += f" (redirects to {final})"
            if best is None or score > best[0]:
                best = (score, final, why)
            if score == 2:
                break
    return (best[1], best[2]) if best else None


_ANCHOR_RE = re.compile(r"<a\b[^>]*href=[\"'](https?://[^\"'#]+)[\"'][^>]*>(.*?)</a>", re.I | re.S)


def related_sites(page_html: str, own_hosts: set[str]) -> list[tuple[str, str]]:
    """(entity name, host) for links whose text is a legal entity on another domain ('Weitere Webseiten')."""
    out: list[tuple[str, str]] = []
    for href, label in _ANCHOR_RE.findall(page_html):
        text = " ".join(re.sub(r"<[^>]+>", " ", label).split())
        host = (re.match(r"https?://([^/:?]+)", href) or [None, ""])[1].lower().removeprefix("www.")
        if not host or host in own_hosts or any(host.endswith("." + h) for h in own_hosts):
            continue
        m = LEGAL_RE.fullmatch(text) or LEGAL_RE.search(text)
        if m and len(text) <= 60:
            name = _clean_entity(m.group(1).split())
            if name and (name, host) not in out:
                out.append((name, host))
    return out[:10]
