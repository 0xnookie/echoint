"""Personal-name helpers: splitting, transliteration, matching, username/email/slug candidates."""

from __future__ import annotations

import re
import unicodedata

_DE = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue"})
_PARTICLES = {"van", "von", "der", "den", "de", "da", "del", "di", "du", "la", "le", "zu", "ter", "ten", "bin", "al"}


def fold(text: str) -> str:
    """ASCII-fold: 'José Müller' -> 'Jose Muller'."""
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")


def translit(text: str) -> str:
    """German-style transliteration: 'Jürgen Müller' -> 'Juergen Mueller'."""
    return fold(text.translate(_DE))


def split_name(full: str) -> tuple[str, str, list[str]]:
    """Return (first, last, middle). Particles stay with the surname: 'Ludwig van Beethoven' -> last='van Beethoven'."""
    parts = [p for p in re.split(r"\s+", full.strip()) if p]
    if not parts:
        return "", "", []
    if len(parts) == 1:
        return parts[0], "", []
    first = parts[0]
    i = len(parts) - 1
    while i > 1 and parts[i - 1].lower() in _PARTICLES:
        i -= 1
    last = " ".join(parts[i:])
    return first, last, parts[1:i]


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", fold(text).lower()) if t]


def _token_variants(word: str) -> set[str]:
    out = {"".join(_tokens(word))}
    out.add("".join(_tokens(translit(word))))
    return {v for v in out if v}


def name_matches(text: str, first: str, last: str) -> bool:
    """True if both first and last name appear as whole words in *text* (accent/umlaut tolerant)."""
    if not text or not first:
        return False
    hay = set(_tokens(text)) | set(_tokens(translit(text)))
    joined = "".join(_tokens(text))
    firsts = _token_variants(first)
    lasts = set()
    for part in last.split():
        if part.lower() in _PARTICLES:
            continue
        lasts |= _token_variants(part)
    if not lasts:
        return bool(firsts & hay)
    first_ok = bool(firsts & hay) or any(f + l in joined for f in firsts for l in lasts)
    last_ok = bool(lasts & hay) or any(f + l in joined for f in firsts for l in lasts)
    return first_ok and last_ok


def _ascii_pairs(first: str, last: str) -> list[tuple[str, str]]:
    pairs = []
    for fn in (fold, translit):
        f = re.sub(r"[^a-z0-9]", "", fn(first).lower())
        l = re.sub(r"[^a-z0-9]", "", fn(last).lower())
        if f and (f, l) not in pairs:
            pairs.append((f, l))
    return pairs


def username_candidates(first: str, last: str, limit: int = 12) -> list[str]:
    out: list[str] = []
    for f, l in _ascii_pairs(first, last):
        if not l:
            out.append(f)
            continue
        for c in (f + l, f"{f}.{l}", f"{f}_{l}", f"{f}-{l}", f[0] + l, f + l[0], l + f, f"{l}.{f}",
                  f"{f[0]}.{l}", f"{f[0]}_{l}", l + f[0]):
            if c not in out:
                out.append(c)
    return out[:limit]


def _local_parts(f: str, l: str) -> tuple[tuple[str, str], ...]:
    return ((f"{f}.{l}", "first.last"), (f"{f}{l}", "firstlast"), (f"{f[0]}{l}", "flast"),
            (f"{f[0]}.{l}", "f.last"), (f, "first"), (f"{f}{l[0]}", "firstl"),
            (f"{f}_{l}", "first_last"), (f"{l}.{f}", "last.first"), (f"{l}{f[0]}", "lastf"),
            (f"{f}-{l}", "first-last"), (l, "last"))


def email_candidates(first: str, last: str, domain: str) -> list[tuple[str, str]]:
    """Common corporate address patterns -> [(address, pattern)]."""
    out: list[tuple[str, str]] = []
    seen = set()
    for f, l in _ascii_pairs(first, last):
        if not l:
            continue
        for local, pattern in _local_parts(f, l):
            addr = f"{local}@{domain}"
            if addr not in seen:
                seen.add(addr)
                out.append((addr, pattern))
    return out


# corporate address formats, most widespread first: the order guesses follow when a company's own format is unknown
COMMON_FORMATS = ("first.last", "flast", "first", "firstlast", "f.last", "last", "firstl", "first_last", "lastf",
                  "last.first", "first-last")

# shared inboxes: never one person's address, so they say nothing about a company's address format
GENERIC_LOCALS = frozenset({
    "info", "hallo", "hello", "kontakt", "contact", "office", "support", "sales", "vertrieb", "service", "team", "mail",
    "jobs", "karriere", "career", "careers", "press", "presse", "buchhaltung", "rechnung", "invoice", "billing",
    "datenschutz", "privacy", "admin", "webmaster", "noreply", "no-reply", "post", "anfrage", "bewerbung", "marketing",
    "hr", "it", "security", "abuse", "legal", "dpo"})


def address_pattern(name: str, email: str) -> str | None:
    """Which address format *email* follows for *name*: 'last' for meier@acme.de and Jonas Meier, else None."""
    first, last, _ = split_name(re.sub(r"^(?:dr|prof)\.?\s+", "", name.strip(), flags=re.I))
    if not first or not last:
        return None
    email = email.lower()
    for addr, pattern in email_candidates(first, last, email.rpartition("@")[2]):
        if addr == email:
            return pattern
    return None


def guess_addresses(first: str, last: str, domain: str, known_format: str = "",
                    limit: int = 5) -> list[tuple[str, str]]:
    """Likeliest addresses when none could be verified -> [(address, pattern)].

    The company's own format comes first (in every spelling, 'mueller' and 'muller'), then the most widespread
    formats in the usual spelling. These are guesses for the analyst, never evidence.
    """
    # 'juergen.mueller' before 'jurgen.muller': companies spell umlauts out
    pairs = [(f, l) for f, l in reversed(_ascii_pairs(first, last)) if l]
    by_format: dict[str, list[str]] = {}
    for f, l in pairs:
        for local, pattern in _local_parts(f, l):
            addrs = by_format.setdefault(pattern, [])
            addr = f"{local}@{domain}"
            if addr not in addrs:
                addrs.append(addr)
    out: list[tuple[str, str]] = [(a, known_format) for a in by_format.get(known_format, [])]
    rest = [p for p in COMMON_FORMATS if p != known_format]
    out += [(by_format[p][0], p) for p in rest if by_format.get(p)]
    out += [(a, p) for p in rest for a in by_format.get(p, [])[1:]]
    seen: set[str] = set()
    unique = []
    for addr, pattern in out:
        if addr not in seen:   # 'jdoe' is both flast and firstl for a one-letter surname
            seen.add(addr)
            unique.append((addr, pattern))
    return unique[:limit]


def profile_slugs(first: str, last: str) -> dict[str, list[str]]:
    """Likely vanity URL paths per platform (checked against web archives)."""
    slugs: dict[str, list[str]] = {}
    for f, l in _ascii_pairs(first, last):
        if not l:
            continue
        F, L = f.capitalize(), l.capitalize()
        for platform, items in {
            "LinkedIn": [f"linkedin.com/in/{f}-{l}", f"linkedin.com/in/{f}{l}"],
            "Facebook": [f"facebook.com/{f}.{l}", f"facebook.com/{f}{l}"],
            "MySpace": [f"myspace.com/{f}{l}", f"myspace.com/{f}_{l}", f"myspace.com/{f}.{l}"],
            "Twitter / X": [f"twitter.com/{f}{l}", f"twitter.com/{f}_{l}"],
            "Instagram": [f"instagram.com/{f}.{l}", f"instagram.com/{f}{l}"],
            "XING": [f"xing.com/profile/{F}_{L}"],
            "Google+": [f"plus.google.com/+{F}{L}"],
            "about.me": [f"about.me/{f}{l}"],
        }.items():
            lst = slugs.setdefault(platform, [])
            for item in items:
                if item not in lst:
                    lst.append(item)
    return slugs


# Platforms whose search titles reliably encode the person's role/employer.
_LI_TITLE = re.compile(r"^(?P<name>[^|]+?)\s+[-–—]\s+(?P<rest>.+?)\s*\|\s*LinkedIn", re.I)
_XING_TITLE = re.compile(r"^(?P<name>[^|]+?)\s+[-–—]\s+(?P<rest>.+?)\s*(?:\s[-–—]\s|\|)\s*XING", re.I)
_LI_DESC_FIELDS = {
    "experience": r"(?:Experience|Berufserfahrung|Expérience|Experiencia|Ervaring|Esperienza)\s*:\s*([^·|]+)",
    "education": r"(?:Education|Ausbildung|Formation|Educación|Opleiding|Formazione)\s*:\s*([^·|]+)",
    "location": r"(?:Location|Ort|Lieu|Ubicación|Locatie|Località)\s*:\s*([^·|]+)",
}


def parse_professional_title(title: str, description: str = "") -> dict[str, str]:
    """Extract headline / role / employer / location from LinkedIn or XING page titles & descriptions.

    'Jane Doe - Senior Engineer - ACME Corp | LinkedIn' -> role 'Senior Engineer', employer 'ACME Corp'
    'Jane Doe - Head of Platform at ACME | LinkedIn' -> role 'Head of Platform', employer 'ACME'
    """
    out: dict[str, str] = {}
    title = (title or "").replace("\xa0", " ").strip()
    m = _LI_TITLE.match(title) or _XING_TITLE.match(title)
    if m:
        out["name"] = m.group("name").strip()
        rest = m.group("rest").strip()
        out["headline"] = rest
        parts = [p.strip() for p in re.split(r"\s+[-–—]\s+", rest) if p.strip()]
        if len(parts) >= 2:
            out["role"], out["employer"] = parts[0], parts[-1]
        else:
            at = re.split(r"\s+(?:at|@|bei|chez|en|bij|presso)\s+", rest, maxsplit=1, flags=re.I)
            if len(at) == 2:
                out["role"], out["employer"] = at[0].strip(), at[1].strip()
            elif rest:
                out["employer_or_headline"] = rest
    desc = (description or "").replace("\xa0", " ")
    for key, rx in _LI_DESC_FIELDS.items():
        if m2 := re.search(rx, desc, re.I):
            out[key] = m2.group(1).strip().rstrip(".")
    if "employer" not in out and out.get("experience"):
        out["employer"] = out["experience"]
    return out
