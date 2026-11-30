"""Read public web pages for mentions of a person: role, organisation, linked domains and emails.

Snippets are redacted (street addresses, postcodes, phone numbers) - the goal is the professional footprint,
not someone's whereabouts.
"""

from __future__ import annotations

import html as _html
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from echoint.core.extract import extract_emails
from echoint.core.names import fold

ROLE_PATTERNS = [
    r"Chief (?:Executive|Technology|Operating|Financial|Marketing|Product|Revenue) Officer",
    r"Managing (?:Director|Partner)", r"Co-?Founder", r"Co-?Gr[uü]nder(?:in)?", r"Mitgr[uü]nder(?:in)?",
    r"Gr[uü]nder(?:in)?", r"Founder", r"Gesch[aä]ftsf[uü]hrer(?:in)?", r"Gesch[aä]ftsf[uü]hrung",
    r"Gesch[aä]ftsleiter(?:in)?", r"Gesch[aä]ftsleitung", r"Inhaber(?:in)?", r"Owner", r"Prokurist(?:in)?",
    r"Gesellschafter(?:in)?", r"Vorstandsvorsitzende[rn]?", r"Vorstand", r"Vorsitzende[rn]?", r"Kassierer(?:in)?",
    r"Schriftf[uü]hrer(?:in)?", r"Head of [A-Z][\w&/-]*(?: [A-Z&][\w&/-]*){0,2}", r"Leiter(?:in)? [A-Z][\w-]+",
    r"Teamleiter(?:in)?", r"Team ?Lead", r"Tech(?:nical)? Lead", r"Lead (?:Developer|Engineer)",
    r"Senior (?:Developer|Engineer|Consultant|Manager)", r"Software (?:Engineer|Developer|Architect)",
    r"(?:Shopware|Web|Frontend|Backend|Full[- ]?Stack)[- ]Entwickl(?:er|ung)(?:in)?",
    r"(?:Frontend|Backend|Full[- ]?Stack|Web) Developer", r"Developer", r"Entwickler(?:in)?",
    r"Projektmanager(?:in)?", r"Project Manager", r"Product (?:Owner|Manager)", r"Consultant", r"Berater(?:in)?",
    r"Designer(?:in)?", r"Partner(?:in)?", r"CEO", r"CTO", r"COO", r"CFO", r"CMO", r"CIO", r"CPO",
    r"Director", r"Manager(?:in)?", r"Speaker", r"Referent(?:in)?", r"Autor(?:in)?", r"Author",
]
_QUALIFIER = (r"(?:(?:Operative[rn]?|Technische[rn]?|Kaufm[aä]nnische[rn]?|Stellvertretende[rn]?|Gesch[aä]ftsf[uü]hrende[rn]?|"
              r"Executive|Deputy|Associate|Assistant|Interim|Acting|Regional|Global)\s+)?")
ROLE_RE = re.compile(r"(?<![A-Za-z])" + _QUALIFIER + r"(?:" + "|".join(ROLE_PATTERNS) + r")(?:\s*(?:&|und|and|/)\s*(?:"
                     + "|".join(ROLE_PATTERNS) + r"))?(?![A-Za-z])")

PHONE_RE = re.compile(r"\+?\(?\d[\d\s()/.-]{7,}\d")
STREET_RE = re.compile(r"\b[\wÄÖÜäöüß.-]*(?:stra(?:ss|ß)e|str\.|weg|gasse|platz|allee|ring|damm|ufer|kade|laan|straat|"
                       r"street|road|avenue|lane|chaussee)\s*,?\s*\d+[\w/-]*", re.I)
POSTCODE_RE = re.compile(r"\b\d{4,5}(?:\s?[A-Z]{2})?\s+[A-ZÄÖÜ][\wäöüß-]+")
URL_RE = re.compile(r"\b(?:https?://)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,24})(?:/[^\s]*)?", re.I)
TEAM_LINK_WORDS = re.compile(r"team|about|ueber-?uns|über-?uns|unternehmen|company|impressum|imprint|kontakt|"
                             r"contact|people|leadership|management|agentur|wir|who-we-are|menschen", re.I)
DEFAULT_ORG_PATHS = ["/", "/ueber-uns", "/team", "/about", "/about-us", "/unternehmen", "/impressum", "/imprint",
                     "/kontakt", "/contact"]


def page_text(page: str) -> str:
    page = re.sub(r"<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<(br|/p|/div|/li|/h\d|/td|/tr)[^>]*>", " · ", page, flags=re.I)
    text = _html.unescape(re.sub(r"<[^>]+>", " ", page))
    return re.sub(r"(?:\s*·\s*)+", " · ", " ".join(text.split()))


def site_name(page: str, url: str) -> str:
    m = (re.search(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)', page, re.I)
         or re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:site_name', page, re.I))
    if m:
        return _html.unescape(m.group(1)).strip()
    t = re.search(r"<title[^>]*>(.*?)</title>", page, re.S | re.I)
    if t:
        parts = [p.strip() for p in re.split(r"\s[|–—-]\s", _html.unescape(t.group(1))) if p.strip()]
        if len(parts) > 1:
            return parts[-1]
    return (urlsplit(url).hostname or "").removeprefix("www.")


def page_title(page: str) -> str:
    t = re.search(r"<title[^>]*>(.*?)</title>", page, re.S | re.I)
    return " ".join(_html.unescape(t.group(1)).split()) if t else ""


def redact(snippet: str) -> str:
    s = STREET_RE.sub("[address]", snippet)
    s = POSTCODE_RE.sub("[postcode city]", s)
    s = PHONE_RE.sub("[phone]", s)
    return re.sub(r"(?:\[(?:address|postcode city|phone)\][\s,·]*){2,}", "[contact details] ", s).strip()


@dataclass
class Mention:
    context: str                  # redacted text around the name
    role: str = ""
    emails: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)


def _fold_same_length(text: str) -> str:
    """Lowercase + strip accents character by character, keeping indices aligned with *text*."""
    out = []
    for ch in text:
        f = fold(ch)
        out.append(f.lower() if len(f) == 1 else ch.lower())
    return "".join(out)


def _name_regex(first: str, last: str) -> re.Pattern[str]:
    f, l = re.escape(fold(first).lower()), re.escape(fold(last).lower())
    return re.compile(rf"(?<![a-z]){f}\s+(?:[a-z]\.?\s+){{0,2}}{l}(?![a-z])|(?<![a-z]){l},\s*{f}(?![a-z])")


def provenance(url: str, page: str) -> dict[str, str]:
    """Where and when a page-based fact was read, and a SHA-256 of the page text to prove what it said."""
    import hashlib
    import time as _time

    return {"url": url, "sha256": hashlib.sha256(page_text(page).encode("utf-8")).hexdigest(),
            "retrieved": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())}


_SALUTATION = r"(?:Herrn?|Frau|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Prof\.?|Mevrouw|Meneer|Dhr\.?|Mevr\.?)"


def surname_mentions(text: str, last: str, limit: int = 3) -> list[str]:
    """Snippets where only the surname appears with a salutation ('Herr Mustermann', 'Mr Doe')."""
    if not last or len(last) < 3:
        return []
    variants = {last, fold(last)}
    out: list[str] = []
    for v in variants:
        for m in re.finditer(_SALUTATION + r"\s+" + re.escape(v) + r"(?![\w-])", text):
            snip = " ".join(text[max(0, m.start() - 80): m.end() + 80].split())
            if snip not in out:
                out.append(snip)
            if len(out) >= limit:
                return out
    return out


def find_mentions(text: str, first: str, last: str, window: int = 120) -> list[Mention]:
    """Locate the person's name in page text and describe each occurrence.

    The snippet is the name plus its own role or the text right after it - never the text *before* the
    name, which on team pages belongs to other people.
    """
    low = _fold_same_length(text)
    out: list[Mention] = []
    seen: set[str] = set()
    matches = list(_name_regex(first, last).finditer(low))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        after = text[m.end(): min(end, m.end() + window)]
        name = text[m.start():m.end()]
        # the role usually follows the name on team pages ("Jane Doe  CEO & Founder")
        rm = ROLE_RE.search(after[:60])
        if rm:
            role = rm.group(0).strip()
            snippet = f"{name}{after[:rm.end()]}"
        else:
            before = text[max(0, m.start() - 40): m.start()]
            rb = [r for r in ROLE_RE.finditer(before) if before[r.end():].strip(" ,·:-") == ""]
            role = rb[-1].group(0).strip() if rb else ""  # "CEO: Jane Doe"
            snippet = f"{role + ' ' if role else ''}{name}{after[:80]}"
        ctx = redact(" ".join(snippet.split()).strip(" ·"))
        if ctx[:80] in seen:
            continue
        seen.add(ctx[:80])
        domains = []
        for dm in URL_RE.finditer(after):
            if dm.end() >= len(after) and len(after) == window:
                continue  # cut off by the window: possibly a truncated hostname
            d = dm.group(1).lower().removeprefix("www.")
            if "." in d and not d.endswith((".png", ".jpg", ".svg", ".gif", ".webp")) and d not in domains:
                domains.append(d)
        out.append(Mention(context=ctx[:220], role=role, emails=sorted(extract_emails(after)), domains=domains[:4]))
    return out


def org_page_links(page: str, base: str, limit: int = 8) -> list[str]:
    """Team/about/imprint/contact pages on the same site, plus common default paths."""
    host = (urlsplit(base).hostname or "").removeprefix("www.")
    found: list[str] = []
    for m in re.finditer(r'<a[^>]+href=["\']([^"\'#]+)["\'][^>]*>(.*?)</a>', page, re.S | re.I):
        href, label = m.group(1), re.sub(r"<[^>]+>", " ", m.group(2))
        url = urljoin(base, href)
        h = (urlsplit(url).hostname or "").removeprefix("www.")
        if h != host or not url.startswith("http"):
            continue
        if TEAM_LINK_WORDS.search(urlsplit(url).path) or TEAM_LINK_WORDS.search(label):
            url = url.split("?", 1)[0].rstrip("/")
            if url not in found:
                found.append(url)
    root = f"{urlsplit(base).scheme}://{urlsplit(base).hostname}"
    for path in DEFAULT_ORG_PATHS[1:]:
        u = root + path
        if u not in found:
            found.append(u)
    return found[:limit]


_NAME_TOKEN = r"[A-ZÄÖÜ][a-zäöüßéèáàíóúñç'\-]{1,24}"
_PEOPLE_RE = re.compile(
    rf"(?<![\w])((?:Dr\.\s+|Prof\.\s+)?{_NAME_TOKEN}(?:\s+(?:von|van|de|der|den|da|di|du|le|la|zu)?\s*{_NAME_TOKEN}){{1,2}})"
    r"\s*[·|,:–—\-]?\s*(?:\(\s*)?"
    rf"({ROLE_RE.pattern})"
)
_NOT_NAMES = {
    "unser", "unsere", "unser team", "team", "our", "the", "meet", "kontakt", "contact", "uber", "über", "uns", "jobs",
    "karriere", "careers", "head", "senior", "junior", "lead", "ihr", "ihre", "mehr", "neue", "neuer", "wir", "suchen",
    "about", "people", "management", "leadership", "board", "vorstand", "impressum", "imprint", "datenschutz",
    "privacy", "home", "news", "blog", "partner", "kunden", "clients", "services", "leistungen", "projekte", "agentur",
    "geschäftsführer", "geschäftsführung", "inhaber", "owner", "founder", "gründer", "manager", "developer",
}


def extract_people(text: str, limit: int = 200) -> list[tuple[str, str]]:
    """(name, role) pairs from team/about/imprint page text: 'Jane Doe · Head of Platform', 'Geschäftsführer: ...'.

    Heuristic: two or three capitalised words directly followed by a role keyword. Common page words are
    filtered out; results are leads that callers should score, not facts.
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for m in _PEOPLE_RE.finditer(text):
        words = m.group(1).split()
        while words and words[0].lower() in _NOT_NAMES:   # "Team Jane Doe" -> "Jane Doe"
            words = words[1:]
        name = " ".join(words)
        role = " ".join(m.group(2).split())
        tokens = [t.lower() for t in words if t.lower() not in ("dr.", "prof.")]
        if any(t in _NOT_NAMES for t in tokens) or len(tokens) < 2 or name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append((name, role))
        if len(out) >= limit:
            break
    # "Geschäftsführer: Jane Doe, John Smith" (imprint style: role first)
    for m in re.finditer(rf"({ROLE_RE.pattern})\s*:\s*((?:{_NAME_TOKEN}\s+{_NAME_TOKEN}(?:,\s*|\s+und\s+|\s+and\s+)?)+)", text):
        role = " ".join(m.group(1).split())
        for name in re.split(r",\s*|\s+und\s+|\s+and\s+", m.group(m.lastindex or 2)):
            name = " ".join(name.split())
            if len(name.split()) >= 2 and name.lower() not in seen and not any(t.lower() in _NOT_NAMES for t in name.split()):
                seen.add(name.lower())
                out.append((name, role))
    return out


_IMG_RE = re.compile(r"<img\b[^>]*>", re.I)
_ATTR_RE = re.compile(r'([\w:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')
_NOT_A_PORTRAIT = re.compile(r"logo|icon|sprite|placeholder|favicon|badge|banner|\.svg(?:$|\?)|data:image/svg", re.I)


def _img_src(tag: str) -> str:
    attrs = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3)) for m in _ATTR_RE.finditer(tag)}
    for key in ("data-src", "data-lazy-src", "data-original", "src"):
        v = (attrs.get(key) or "").strip()
        if v and not v.startswith("data:"):
            return v
    srcset = attrs.get("srcset") or attrs.get("data-srcset") or ""
    return srcset.split(",")[0].strip().split(" ")[0] if srcset else ""


def find_photo(page: str, first: str, last: str, base_url: str) -> str | None:
    """A portrait of the person on a team/about page.

    Prefers an <img> whose alt/title names the person; otherwise the closest image *before* the name
    inside the same card (team grids put the photo above the name). Logos and icons are ignored.
    """
    name_rx = _name_regex(first, last)
    for m in _IMG_RE.finditer(page):
        tag = m.group(0)
        attrs = " ".join(v for k, v1, v2 in _ATTR_RE.findall(tag) if k.lower() in ("alt", "title")
                         for v in (v1 or v2,))
        if attrs and name_rx.search(_fold_same_length(_html.unescape(attrs))):
            src = _img_src(tag)
            if src and not _NOT_A_PORTRAIT.search(src):
                return urljoin(base_url, _html.unescape(src))
    low = _fold_same_length(page)
    for m in name_rx.finditer(low):
        window = page[max(0, m.start() - 900): m.start()]
        imgs = list(_IMG_RE.finditer(window))
        if not imgs:
            continue
        src = _img_src(imgs[-1].group(0))
        between = window[imgs[-1].end():]
        # more than two closing blocks between photo and name = probably a different card
        if src and not _NOT_A_PORTRAIT.search(src) and len(re.findall(r"</(?:div|li|article|section)>", between)) <= 2:
            return urljoin(base_url, _html.unescape(src))
    return None


_NAME_TOKEN_RE = re.compile(rf"(?<![\w-]){_NAME_TOKEN}")


def address_formats(text: str, domain: str, window: int = 160) -> dict[str, tuple[str, str]]:
    """{address: (format, name)} for staff addresses at *domain* on a page, each explained by a name printed
    next to it: 'Jonas Meier · Vertrieb · meier@acme.de' -> ('last', 'Jonas Meier').

    Shared inboxes and addresses no nearby name explains are skipped, so a format is only ever read from
    a person's name and their own address side by side.
    """
    from echoint.core.names import GENERIC_LOCALS, address_pattern

    lower = text.lower()
    out: dict[str, tuple[str, str]] = {}
    for addr in sorted(extract_emails(text, domain)):
        local = addr.partition("@")[0]
        if local in GENERIC_LOCALS:
            continue
        at = re.search(r"(?<![\w.+-])" + re.escape(local) + r"\s*(?:@|\[at\]|\(at\))", lower)
        if not at:
            continue
        lo = max(0, at.start() - window)
        tokens = [(m.start() + lo, m.end() + lo, m.group(0)) for m in _NAME_TOKEN_RE.finditer(text[lo:at.end() + window])]
        best: tuple[int, str, str] | None = None
        for i in range(len(tokens)):
            run = [tokens[i]]
            for nxt in tokens[i + 1:i + 3]:   # 'Jonas Meier', 'Anna Maria Schmidt'
                if text[run[-1][1]:nxt[0]].strip():
                    break
                run.append(nxt)
            if len(run) < 2 or any(t[2].lower() in _NOT_NAMES for t in run):
                continue
            for size in (2, 3)[:len(run) - 1]:
                name = " ".join(t[2] for t in run[:size])
                pattern = address_pattern(name, addr)
                distance = min(abs(run[0][0] - at.start()), abs(run[size - 1][1] - at.start()))
                if pattern and (best is None or distance < best[0]):
                    best = (distance, pattern, name)
        if best:
            out[addr] = (best[1], best[2])
    return out


def person_like_email(email: str, first: str, last: str) -> bool:
    local = fold(email.split("@", 1)[0]).lower()
    f, l = fold(first).lower(), fold(last).lower()
    return bool(l and l in local) or (len(f) > 2 and local.startswith(f)) or local in {f[:1] + l, f + l[:1]}
