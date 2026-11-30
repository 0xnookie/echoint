"""Person footprint: find a named individual's profiles, employers, affiliations, addresses and archives.

Every candidate is scored. A name match alone is only *medium* confidence, because namesakes are common.
Matching an independent hint (company, location, domain, known email or username) raises it to *high*.
User-supplied identifiers are *high*. Nothing here logs in, bypasses access controls or contacts the person.
"""

from __future__ import annotations

import hashlib
import html
import re
from typing import AsyncIterator
from urllib.parse import quote, urlsplit

from echoint import __version__
from echoint.core.http import SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType, is_guess
from echoint.core.names import (
    GENERIC_LOCALS,
    email_candidates,
    fold,
    guess_addresses,
    name_matches,
    parse_professional_title,
    profile_slugs,
    split_name,
    username_candidates,
)
from echoint.core.pages import (
    address_formats,
    find_mentions,
    find_photo,
    org_page_links,
    page_text,
    page_title,
    person_like_email,
    provenance,
    site_name,
    surname_mentions,
)
from echoint.core.orgs import role_type
from echoint.core.search import has_search, web_search
from echoint.modules.base import Context, Module, ScanOptions, register
from echoint.modules.email import FREE_PROVIDERS

P = (TargetType.PERSON,)
CDX = "https://web.archive.org/cdx/search/cdx"

PLATFORM_PATTERNS: list[tuple[str, str]] = [
    ("LinkedIn", r"^https?://(?:[a-z]{2,3}\.)?linkedin\.com/in/([^/?#]+)"),
    ("XING", r"^https?://(?:www\.)?xing\.com/profile/([^/?#]+)"),
    ("Facebook", r"^https?://(?:www\.|m\.|[a-z]{2}-[a-z]{2}\.)?facebook\.com/(?!pages/|groups/|events/|public/|"
                 r"people/|profile\.php|login|sharer|watch|marketplace|hashtag)([A-Za-z0-9.]{3,})/?(?:$|\?)"),
    ("Facebook", r"^https?://(?:www\.)?facebook\.com/people/[^/]+/(\d+)"),
    ("Instagram", r"^https?://(?:www\.)?instagram\.com/(?!p/|reel/|explore/|stories/|accounts/)([A-Za-z0-9_.]{2,30})/?(?:$|\?)"),
    ("Twitter / X", r"^https?://(?:www\.|mobile\.)?(?:twitter|x)\.com/(?!i/|search|hashtag|intent|share|home)"
                    r"([A-Za-z0-9_]{1,15})/?(?:$|\?)"),
    ("GitHub", r"^https?://(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/?(?:$|\?)"),
    ("MySpace", r"^https?://(?:www\.)?myspace\.com/([A-Za-z0-9_.-]{2,})/?(?:$|\?)"),
    ("TikTok", r"^https?://(?:www\.)?tiktok\.com/@([A-Za-z0-9_.]{2,24})"),
    ("YouTube", r"^https?://(?:www\.|m\.)?youtube\.com/(?:@|c/|user/)([A-Za-z0-9_.-]+)"),
    ("Medium", r"^https?://(?:www\.)?medium\.com/@([A-Za-z0-9_.-]+)"),
    ("about.me", r"^https?://(?:www\.)?about\.me/([A-Za-z0-9_.-]+)"),
    ("Google+", r"^https?://plus\.google\.com/\+?([A-Za-z0-9_.-]+)"),
    ("Threads", r"^https?://(?:www\.)?threads\.net/@([A-Za-z0-9_.]+)"),
    ("Bluesky", r"^https?://bsky\.app/profile/([A-Za-z0-9.-]+)"),
    ("Reddit", r"^https?://(?:www\.|old\.)?reddit\.com/(?:user|u)/([A-Za-z0-9_-]+)"),
    ("ORCID", r"^https?://orcid\.org/(\d{4}-\d{4}-\d{4}-\d{3}[\dX])"),
    ("ResearchGate", r"^https?://(?:www\.)?researchgate\.net/profile/([A-Za-z0-9_-]+)"),
    ("Crunchbase", r"^https?://(?:www\.)?crunchbase\.com/person/([a-z0-9-]+)"),
    ("Stack Overflow", r"^https?://(?:www\.)?stackoverflow\.com/users/(\d+(?:/[a-z0-9-]+)?)"),
    ("Pinterest", r"^https?://(?:[a-z]{2,3}\.)?pinterest\.[a-z.]{2,6}/(?!pin/)([A-Za-z0-9_]{3,})/?$"),
]
_PLATFORM_RES = [(site, re.compile(rx, re.I)) for site, rx in PLATFORM_PATTERNS]
# Platforms whose identifier is a portable username worth pivoting on.
HANDLE_PLATFORMS = {"Instagram", "Twitter / X", "GitHub", "TikTok", "Medium", "Reddit", "Threads", "MySpace",
                    "YouTube", "Pinterest", "about.me"}
PROFESSIONAL = {"LinkedIn", "XING"}
CASE_INSENSITIVE = {"Twitter / X", "GitHub", "Instagram", "Facebook", "MySpace", "TikTok", "Medium", "Reddit",
                    "Threads", "about.me", "Pinterest", "LinkedIn"}
LOGIN_WALL = re.compile(r"log ?in|sign ?up|anmelden|registrieren|se connecter|join linkedin|authwall|captcha|"
                        r"checking your browser|just a moment|security check|access denied|page not found|"
                        r"profile not found|seite nicht gefunden|404", re.I)
IMPERSONATION = re.compile(r"\b(?:not actually|not the real|fake|parody|fan ?(?:page|account|club)|unofficial|"
                           r"impersonat\w*|tribute|satire|bot account|not affiliated)\b", re.I)
_NEGATION = re.compile(r"\b(?:not|no|non|ex|former|formerly|fake|never|nicht|kein|ehemals?)\W*$", re.I)


def classify_profile(url: str) -> tuple[str, str, str] | None:
    """Return (site, identifier, canonical_url) for a social/professional profile URL."""
    url = html.unescape(url.strip())
    for site, rx in _PLATFORM_RES:
        m = rx.match(url)
        if m:
            ident = m.group(1).rstrip("/")
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            host = CANON_HOST.get(site, host)
            if site == "LinkedIn":
                path = f"/in/{ident.lower()}"
            elif site == "Twitter / X":
                path = f"/{ident.lower()}"
            else:
                path = parts.path.rstrip("/") or "/"
                if site in CASE_INSENSITIVE:
                    path = path.lower()
            return site, ident, f"https://{host}{path}"
    return None


CANON_HOST = {
    "LinkedIn": "www.linkedin.com", "XING": "www.xing.com", "Facebook": "www.facebook.com",
    "Instagram": "www.instagram.com", "Twitter / X": "x.com", "GitHub": "github.com", "MySpace": "myspace.com",
    "TikTok": "www.tiktok.com", "YouTube": "www.youtube.com", "Medium": "medium.com", "about.me": "about.me",
    "Google+": "plus.google.com", "Threads": "www.threads.net", "Bluesky": "bsky.app", "Reddit": "www.reddit.com",
    "ORCID": "orcid.org", "ResearchGate": "www.researchgate.net", "Crunchbase": "www.crunchbase.com",
    "Stack Overflow": "stackoverflow.com", "Pinterest": "www.pinterest.com",
}


def hint_in(text: str, hint: str) -> bool:
    """Whole-word, accent-insensitive match of *hint* in *text* that is not negated ('Not Microsoft')."""
    hint = re.sub(r"\s+", " ", fold(hint).lower().strip(" @"))
    if not hint:
        return False
    low = fold(text).lower()
    for m in re.finditer(r"(?<![a-z0-9])" + re.escape(hint) + r"(?![a-z0-9])", low):
        if not _NEGATION.search(low[max(0, m.start() - 25):m.start()]):
            return True
    return False


def score(text: str, ctx: Context, first: str, last: str, base: str = "medium") -> tuple[str, list[str]]:
    """Confidence that *text* (profile title, bio, ...) describes the target person."""
    if not name_matches(text, first, last):
        return "low", ["name not confirmed"]
    if IMPERSONATION.search(text):
        return "low", ["parody/impersonation markers in profile"]
    if last and "-" not in last:
        m = re.search(rf"(?<![\w-])(?:{re.escape(last)}-[^\W\d_]{{2,}}|[^\W\d_]{{2,}}-{re.escape(last)})(?![\w-])", text, re.I)
        if m:
            # "Doe-Smith" is not "Doe": a double surname is usually someone else (or a married name)
            return "low", [f"different (double) surname {m.group(0)} - probably a namesake"]
    reasons = ["name match"]
    conf = base
    hints = ctx.options.person
    for label, value in (("company", hints.company), ("location", hints.location), ("domain", hints.domain)):
        if value and hint_in(text, value):
            reasons.append(f"{label} match")
            conf = "high"
    for u in hints.usernames:
        if hint_in(text, u):
            reasons.append("username match")
            conf = "high"
    for e in hints.emails:
        if e.lower() in text.lower():
            reasons.append("email match")
            conf = "high"
    return conf, reasons


AMBIGUOUS = ("match equally", "less prominent", "namesake", "impersonation")
_VANITY = re.compile(r"^[a-z][a-z0-9]{2,}(?:[._][a-z0-9]+)?$")


def linkedin_vanity(url: str) -> str | None:
    """'https://www.linkedin.com/in/janedoe' -> 'janedoe'; auto slugs with hashes/hyphens -> None."""
    m = re.search(r"/(?:in|profile)/([^/?#]+)", url)
    if not m:
        return None
    slug = m.group(1).lower()
    if "-" in slug or re.search(r"\d{4,}", slug) or not _VANITY.match(slug):
        return None
    return slug


def attribution(conf: str, reasons: list[str]) -> str | None:
    """Confidence for facts (employer, location, email) taken *from* a candidate profile.

    Ambiguous or weak candidates contribute nothing; name-only (medium) ones only at low confidence.
    """
    if conf == "low" or any(a in r for r in reasons for a in AMBIGUOUS):
        return None
    return "low" if conf == "medium" else "high"


def homoglyph(handle: str, others: list[str]) -> bool:
    """'janedoeIl' imitating 'janedoell' (capital I for l, 0 for o, 1 for l)."""
    if not handle:
        return False
    swapped = handle.replace("I", "l").replace("0", "o").replace("1", "l").lower()
    return swapped != handle.lower() and swapped in {o.lower() for o in others if o}


def rank_candidates(cands: list[dict]) -> None:
    """Resolve ambiguity among candidates from one source (each: conf, reasons, prominence).

    Several equally strong matches are downgraded unless one is clearly the most prominent (e.g. the
    official account of a public figure). Once a strong match exists, name-only ones are likely namesakes.
    """
    highs = [c for c in cands if c["conf"] == "high"]
    if len(highs) > 1:
        highs.sort(key=lambda c: c.get("prominence", 0), reverse=True)
        top, second = highs[0].get("prominence", 0), highs[1].get("prominence", 0)
        keep = highs[0] if top >= 50 and top >= 10 * max(second, 1) else None
        for c in highs:
            if c is keep:
                c["reasons"].append(f"most prominent of {len(highs)} matches")
            else:
                c["conf"] = "medium"
                c["reasons"].append(f"{len(highs)} candidates match equally" if keep is None
                                    else "less prominent than the best match")
    if any(c["conf"] == "high" for c in cands):
        for c in cands:
            exempt = ("match equally", "less prominent", "title unavailable")  # no title = unknown, not namesake
            if c["conf"] == "medium" and not any(x in r for r in c["reasons"] for x in exempt):
                c["conf"] = "low"
                c["reasons"].append("likely namesake (a stronger match exists)")


def _person(target: str) -> tuple[str, str]:
    return ("person", target)


class _PersonModule(Module):
    targets = P
    category = "person"

    def names(self, target: str) -> tuple[str, str]:
        first, last, _ = split_name(target)
        return first, last

    def account(self, target: str, site: str, url: str, confidence: str, evidence: str, **data) -> list:
        """ACCOUNT finding + person->account relation (+ username node for portable handles)."""
        out: list = []
        info = {"site": site, "confidence": confidence, "evidence": evidence, **{k: v for k, v in data.items() if v}}
        out.append(self.F(Kind.ACCOUNT, url, info))
        out.append(self.R(_person(target), "has_account", ("account", url), confidence, evidence))
        handle = data.get("username")
        if handle and site in HANDLE_PLATFORMS:
            out.append(self.R(("account", url), "has_username", ("username", handle), "high", site))
        return out

    def employment(self, target: str, parsed: dict, confidence: str, evidence: str, as_of: str = "",
                   reasons: list[str] | None = None) -> list:
        """Organisation/location edges from a profile headline (see :func:`attribution`)."""
        out: list = []
        confidence = attribution(confidence, reasons or [])
        if confidence is None:
            return out
        if as_of:
            as_of = f"{as_of[:4]}-{as_of[4:6]}" if as_of.isdigit() else as_of
            evidence = f"{evidence} (as of {as_of})"
        employer = (parsed.get("employer") or "").strip(" ,·")
        if employer and len(employer) <= 120:
            out.append(self.F(Kind.ORGANIZATION, employer, {"context": evidence, "role": parsed.get("role", "")}))
            out.append(self.R(_person(target), "works_at", ("organization", employer), confidence, evidence,
                              role=parsed.get("role", ""), as_of=as_of))
        if parsed.get("education"):
            school = parsed["education"].strip(" ,·")
            out.append(self.F(Kind.ORGANIZATION, school, {"context": evidence, "type": "education"}))
            out.append(self.R(_person(target), "educated_at", ("organization", school), confidence, evidence))
        if parsed.get("location"):
            loc = parsed["location"].strip(" ,·")
            out.append(self.F(Kind.LOCATION, loc, {"context": evidence}))
            out.append(self.R(_person(target), "located_in", ("location", loc), confidence, evidence, as_of=as_of))
        return out


@register
class PersonWeb(_PersonModule):
    name = "person-web"
    description = "Web search dorks for profiles (LinkedIn, XING, Facebook, Instagram, X, GitHub, MySpace...) and mentions"

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not has_search(ctx, ctx.options.scrape_search):
            return False, ("no web search provider - set a brave/serper/serpapi/exa/tavily key or settings.searxng_url, "
                           "or pass profile URLs with --profile")
        return super().available(ctx)

    def queries(self, target: str, opts: ScanOptions) -> list[str]:
        """Exact name, handle forms, platform dorks, registers and every known hint.

        Rare names often return nothing for the bare quoted name in some indexes; the handle forms
        ("janedoe", "jane.doe") and combinations with organisations are what surface them.
        """
        first, last = self.names(target)
        n = f'"{target}"'
        handles = username_candidates(first, last, limit=2) if last else []
        q = [n, *[f'"{hd}"' for hd in handles]]
        q += [f"{n} site:linkedin.com/in", f"{n} site:xing.com/profile", f"{n} site:facebook.com",
              f"{n} site:instagram.com", f"{n} site:x.com", f"{n} site:github.com", f"{n} site:myspace.com",
              f"{n} site:tiktok.com", f"{n} site:northdata.de OR site:companyhouse.de OR site:opencorporates.com",
              f"{n} (CEO OR founder OR Geschäftsführer OR Gründer OR Inhaber OR team)"]
        h = opts.person
        for hint in (h.company, h.domain, h.location):
            if hint:
                q.append(f'{n} "{hint}"')
        for u in h.usernames[:2]:
            q.append(f'"{u}"')
        return list(dict.fromkeys(q))

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        mentions = 0
        problems: list[str] = []
        for query in self.queries(target, ctx.options):
            results, probs = await web_search(ctx, query, 20, allow_scrape=ctx.options.scrape_search,
                                              relevant=lambda r: name_matches(r.text, first, last))
            problems += probs
            cands: list[dict] = []
            for r in results:
                prof = classify_profile(r.url)
                conf, reasons = score(r.text, ctx, first, last)
                if prof:
                    cands.append({"r": r, "prof": prof, "conf": conf, "reasons": reasons})
                elif mentions < ctx.options.limit and mentions < 40:
                    mentions += 1
                    yield self.F(Kind.URL, r.url, {"category": "web-mention", "title": r.title,
                                                   "snippet": r.snippet[:240], "confidence": conf})
            rank_candidates(cands)  # one query = one platform: several equal matches are namesakes
            for c in cands:
                r, (site, ident, url) = c["r"], c["prof"]
                for item in self.account(target, site, url, c["conf"], f"web search ({r.engine})",
                                         username=ident if site in HANDLE_PLATFORMS else "", title=r.title,
                                         snippet=r.snippet[:240], reasons=c["reasons"]):
                    yield item
                if site in PROFESSIONAL:
                    for item in self.employment(target, parse_professional_title(r.title, r.snippet), c["conf"],
                                                f"{site} search result", reasons=c["reasons"]):
                        yield item
        if problems:
            self.note("; ".join(sorted(set(problems)))[:300])


async def archived_page(ctx: Context, ts: str, url: str) -> tuple[str, str]:
    """Fetch an archived snapshot (raw, no Wayback toolbar) and return (title, description)."""
    text = await ctx.http.get_text(f"https://web.archive.org/web/{ts}id_/{url}", none_on=(404, 403),
                                   timeout=30, retries=1) or ""
    text = text[:600_000]
    t = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    d = (re.search(r'<meta[^>]+(?:property|name)=["\']og:description["\'][^>]+content=["\']([^"\']*)', text, re.I)
         or re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)', text, re.I))
    clean = lambda s: " ".join(html.unescape(s or "").split())  # noqa: E731
    return clean(t.group(1) if t else ""), clean(d.group(1) if d else "")


def _canonical_archive_url(original: str) -> str:
    try:
        parts = urlsplit(original if "://" in original else "http://" + original)
    except ValueError:
        return original
    host = (parts.hostname or "").lower()
    if host.endswith("linkedin.com"):
        host = "www.linkedin.com"
    elif not host.startswith("www.") and host.count(".") == 1:
        host = "www." + host
    return f"https://{host}{parts.path.rstrip('/')}"


@register
class PersonWayback(_PersonModule):
    name = "person-wayback"
    description = "Wayback Machine hunt for likely profile URLs (LinkedIn, Facebook, MySpace, XING, Google+...) with archived headlines"
    timeout = 300
    rate_limits = {"web.archive.org": 1.0}
    PREFIX = {"LinkedIn", "XING"}
    PER_PLATFORM = {"LinkedIn": 6, "XING": 3}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        import asyncio

        first, last = self.names(target)
        if not last:
            self.note("needs first and last name")
            return
        sem = asyncio.Semaphore(3)  # platforms in parallel; the web.archive.org rate limit still applies

        async def guarded(platform: str, paths: list[str]):
            async with sem:
                return await self._platform(target, platform, paths, ctx, first, last)

        results = await asyncio.gather(*(guarded(p, paths) for p, paths in profile_slugs(first, last).items()))
        failures = 0
        for items, failed in results:
            failures += failed
            for item in items:
                yield item
        if failures:
            self.note(f"{failures} archive lookups failed")

    async def _platform(self, target: str, platform: str, paths: list[str], ctx: Context, first: str,
                        last: str) -> tuple[list, int]:
        out: list = []
        failures = 0
        candidates: dict[str, dict] = {}
        for path in paths:
            params = {"url": path, "output": "json", "filter": "statuscode:200"}
            if platform in self.PREFIX:
                params |= {"matchType": "prefix", "collapse": "urlkey", "fl": "original,timestamp", "limit": "60"}
            else:
                params |= {"collapse": "timestamp:6", "fl": "original,timestamp", "limit": "400"}
            try:
                payload = await ctx.http.get_json(CDX, params=params, timeout=30, retries=1)
            except SourceError:
                failures += 1
                continue
            for original, ts in (payload or [])[1:]:
                url = _canonical_archive_url(original)
                c = candidates.setdefault(url, {"first": ts, "last": ts, "months": set(), "original": original})
                c["first"], c["last"] = min(c["first"], ts), max(c["last"], ts)
                if c["last"] == ts:
                    c["original"] = original
                c["months"].add(ts[:6])
        # LinkedIn/XING prefix hits include namesakes ("jane-doe-4b21a"): check each one's archived title.
        limit = self.PER_PLATFORM.get(platform, 1)
        scored: list[dict] = []
        for url, c in sorted(candidates.items(), key=lambda kv: -len(kv[1]["months"]))[:limit]:
            if platform in self.PREFIX:  # prefix listings only carry the first capture: fetch the latest
                try:
                    latest = await ctx.http.get_json(CDX, params={
                        "url": c["original"].split("://", 1)[-1].split("?", 1)[0], "output": "json",
                        "fl": "timestamp,original", "filter": "statuscode:200", "limit": "-1"},
                        timeout=30, retries=1)
                    rows = (latest or [])[1:]
                    if rows:
                        c["last"], c["original"] = rows[-1][0], rows[-1][1]
                except SourceError:
                    failures += 1
            try:
                title, desc = await archived_page(ctx, c["last"], c["original"])
            except SourceError:
                title, desc = "", ""
            wall = not title or (bool(LOGIN_WALL.search(title)) and not name_matches(title, first, last))
            if wall:
                title, desc = "", ""
                conf, reasons = "low", ["archived page has no usable title (login wall / bot check)"]
                if platform in PROFESSIONAL:
                    conf, reasons = "medium", ["exact name slug archived; title unavailable (login wall)"]
            else:
                conf, reasons = score(f"{title} {desc} {url}", ctx, first, last)
                if conf == "low" and platform in PROFESSIONAL:
                    continue  # a different person under a similar slug
            prof = classify_profile(url)
            scored.append({"url": prof[2] if prof else url, "ident": prof[1] if prof else "", "c": c,
                           "title": title, "desc": desc, "conf": conf, "reasons": reasons,
                           "prominence": len(c["months"])})
        rank_candidates(scored)
        for s in scored:
            c = s["c"]
            out += self.account(target, platform, s["url"], s["conf"], "Wayback Machine archive",
                                username=s["ident"] if platform in HANDLE_PLATFORMS else "",
                                title=s["title"], description=s["desc"][:240],
                                first_archived=f"{c['first'][:4]}-{c['first'][4:6]}",
                                last_archived=f"{c['last'][:4]}-{c['last'][4:6]}",
                                archive=f"https://web.archive.org/web/{c['last']}/{c['original']}",
                                reasons=s["reasons"])
            if platform in PROFESSIONAL and s["title"]:
                out += self.employment(target, parse_professional_title(s["title"], s["desc"]), s["conf"],
                                       f"archived {platform} profile", as_of=c["last"][:8], reasons=s["reasons"])
        return out, failures


@register
class PersonProfiles(_PersonModule):
    name = "person-profiles"
    description = "Process known identifiers (--email/--username/--profile): link them and pull archived headlines"
    rate_limits = {"web.archive.org": 1.5}

    def enabled_by_options(self, options: ScanOptions) -> bool:
        h = options.person
        return bool(h.emails or h.usernames or any(classify_profile(u) for u in h.profiles))

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        h = ctx.options.person
        profiles = [u for u in h.profiles if classify_profile(u)]  # other URLs are read by person-pages
        for email in h.emails:
            email = email.strip().lower()
            yield self.F(Kind.EMAIL, email, {"confidence": "high", "context": "provided by analyst"})
            yield self.R(_person(target), "has_email", ("email", email), "high", "provided by analyst")
            domain = email.rpartition("@")[2]
            if domain not in FREE_PROVIDERS:
                yield self.R(_person(target), "affiliated_with", ("domain", domain), "medium",
                             "uses an address at this organisation's domain")
        for u in h.usernames:
            yield self.R(_person(target), "has_username", ("username", u.lstrip("@")), "high", "provided by analyst")
        for raw in profiles:
            site, ident, url = classify_profile(raw)
            snap = None
            try:
                payload = await ctx.http.get_json(CDX, params={"url": url.split("://", 1)[-1], "output": "json",
                                                               "fl": "timestamp,original", "filter": "statuscode:200",
                                                               "limit": "-1"}, timeout=40, retries=1)
                rows = (payload or [])[1:]
                snap = rows[-1] if rows else None
            except SourceError:
                pass
            title = desc = ""
            if snap:
                try:
                    title, desc = await archived_page(ctx, snap[0], snap[1])
                except SourceError:
                    pass
            for item in self.account(target, site, url, "high", "provided by analyst",
                                     username=ident if site in HANDLE_PLATFORMS else "", title=title,
                                     description=desc[:240],
                                     archive=f"https://web.archive.org/web/{snap[0]}/{snap[1]}" if snap else ""):
                yield item
            if site in PROFESSIONAL and title:
                conf, why = score(f"{title} {desc}", ctx, first, last, base="high")
                for item in self.employment(target, parse_professional_title(title, desc), conf,
                                            f"archived {site} profile", as_of=snap[0][:8] if snap else "",
                                            reasons=why):
                    yield item


@register
class PersonGitHub(_PersonModule):
    name = "person-github"
    description = "GitHub users with this full name: company, location, website, public email, linked X account"
    optional_key = "github"
    rate_limits = {"api.github.com": 2.0}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if key := self.key(ctx):
            headers["Authorization"] = f"Bearer {key}"
        data = await ctx.http.get_json("https://api.github.com/search/users",
                                       params={"q": f'fullname:"{target}"', "per_page": 10}, headers=headers)
        items = (data or {}).get("items", [])
        if (data or {}).get("total_count", 0) > 5:
            self.note(f"{data['total_count']} GitHub users share this name; checked the top 5")
        cands: list[dict] = []
        for item in items[:5]:
            u = await ctx.http.get_json(f"https://api.github.com/users/{item['login']}", headers=headers)
            if not u or not name_matches(u.get("name") or "", first, last):
                continue
            text = " ".join(str(u.get(k) or "") for k in ("name", "company", "location", "bio", "blog", "email"))
            conf, reasons = score(text, ctx, first, last)
            cands.append({"u": u, "conf": conf, "reasons": reasons, "prominence": u.get("followers") or 0})
        logins = [c["u"]["login"] for c in cands] + username_candidates(first, last)
        for c in cands:
            if homoglyph(c["u"]["login"], [x for x in logins if x != c["u"]["login"]]):
                c["conf"], c["prominence"] = "low", 0
                c["reasons"].append("look-alike handle (homoglyphs) - possible impersonation")
        rank_candidates(cands)
        for cand in cands:
            u, conf, reasons = cand["u"], cand["conf"], cand["reasons"]
            url = f"https://github.com/{u['login'].lower()}"
            for x in self.account(target, "GitHub", url, conf, "GitHub user search", username=u["login"],
                                  avatar=u.get("avatar_url"),
                                  name=u.get("name"), company=u.get("company"), location=u.get("location"),
                                  bio=(u.get("bio") or "")[:200], created=(u.get("created_at") or "")[:10],
                                  followers=u.get("followers"), reasons=reasons):
                yield x
            conf = attribution(conf, reasons)
            if conf is None:
                continue  # don't attribute a weak/ambiguous candidate's employer, location or links
            if u.get("company"):
                org = u["company"].lstrip("@").strip()
                yield self.F(Kind.ORGANIZATION, org, {"context": "GitHub profile company"})
                yield self.R(_person(target), "works_at", ("organization", org), conf, f"GitHub profile {url}")
            if u.get("location"):
                yield self.F(Kind.LOCATION, u["location"], {"context": "GitHub profile"})
                yield self.R(_person(target), "located_in", ("location", u["location"]), conf, f"GitHub profile {url}")
            if u.get("email"):
                yield self.F(Kind.EMAIL, u["email"], {"context": "GitHub public email", "confidence": conf})
                yield self.R(_person(target), "has_email", ("email", u["email"]), conf, f"GitHub profile {url}")
            if u.get("twitter_username"):
                xurl = f"https://x.com/{u['twitter_username']}"
                for x in self.account(target, "Twitter / X", xurl, conf, "linked from GitHub profile",
                                      username=u["twitter_username"]):
                    yield x
                yield self.R(("account", url), "same_as", ("account", xurl), "high", "GitHub profile link")
            if u.get("blog"):
                blog = u["blog"] if u["blog"].startswith("http") else f"https://{u['blog']}"
                yield self.F(Kind.SOCIAL, blog, {"site": "website", "found_on": url})


@register
class PersonAcademic(_PersonModule):
    name = "person-academic"
    description = "ORCID and OpenAlex researcher records: institutions, affiliation history, publications"
    rate_limits = {"pub.orcid.org": 0.5, "api.openalex.org": 0.3}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        if not last:
            return
        hints = ctx.options.person
        q = f'given-names:"{first}" AND family-name:"{last}"'
        try:
            data = await ctx.http.get_json("https://pub.orcid.org/v3.0/expanded-search/",
                                           params={"q": q, "rows": 6}, headers={"Accept": "application/json"})
        except SourceError as exc:
            self.note(f"ORCID: {exc}")
            data = None
        results = (data or {}).get("expanded-result") or []
        many = len(results) > 1
        for r in results[:5]:
            insts = r.get("institution-name") or []
            text = " ".join([r.get("given-names") or "", r.get("family-names") or "", r.get("credit-name") or "",
                             *insts])
            conf, reasons = score(text, ctx, first, last, base="low" if many else "medium")
            url = f"https://orcid.org/{r['orcid-id']}"
            for x in self.account(target, "ORCID", url, conf, "ORCID registry", institutions=insts[:12],
                                  other_names=r.get("other-name") or [], reasons=reasons):
                yield x
            for inst in insts[:12]:
                yield self.F(Kind.ORGANIZATION, inst, {"context": "ORCID affiliation", "type": "institution"})
                yield self.R(("account", url), "affiliated_with", ("organization", inst), "high", "ORCID record")
        params = {"search": target, "per-page": 6}
        if key := ctx.config.key("openalex"):
            params["api_key"] = key   # own daily budget; without it, all keyless users on an IP share one
        try:
            oa = await ctx.http.get_json("https://api.openalex.org/authors", params=params)
        except SourceError as exc:
            self.note(f"OpenAlex: {exc}" + ("" if key else " (no 'openalex' key: shared keyless budget may be used up)"))
            return
        if not key and (oa or {}).get("meta", {}).get("notice"):
            self.note("OpenAlex ran without a key on the shared free budget; set an 'openalex' key for your own")
        authors = [a for a in (oa or {}).get("results", []) if name_matches(a.get("display_name", ""), first, last)]
        cands = []
        for a in authors[:4]:
            insts = [i.get("display_name") for i in (a.get("last_known_institutions") or []) if i.get("display_name")]
            history = [(x.get("institution") or {}).get("display_name") for x in (a.get("affiliations") or [])]
            text = " ".join([a.get("display_name", ""), *insts, *[h for h in history if h]])
            conf, reasons = score(text, ctx, first, last, base="low" if len(authors) > 1 else "medium")
            cands.append({"a": a, "insts": insts, "conf": conf, "reasons": reasons,
                          "prominence": a.get("works_count") or 0})
        rank_candidates(cands)
        for cand in cands:
            a, insts, conf, reasons = cand["a"], cand["insts"], cand["conf"], cand["reasons"]
            url = a.get("id", "").replace("https://openalex.org/", "https://openalex.org/authors/")
            for x in self.account(target, "OpenAlex", url, conf, "OpenAlex author record",
                                  works=a.get("works_count"), citations=a.get("cited_by_count"),
                                  institutions=insts, reasons=reasons):
                yield x
            for aff in (a.get("affiliations") or [])[:10]:
                inst = (aff.get("institution") or {}).get("display_name")
                if not inst:
                    continue
                years = sorted(aff.get("years") or [])
                yield self.F(Kind.ORGANIZATION, inst, {"context": "OpenAlex affiliation", "type": "institution"})
                yield self.R(("account", url), "affiliated_with", ("organization", inst), "high", "OpenAlex record",
                             years=f"{years[0]}-{years[-1]}" if years else "")
            orcid = (a.get("ids") or {}).get("orcid")
            if orcid:
                yield self.R(("account", url), "same_as", ("account", orcid.replace("http://", "https://")), "high",
                             "OpenAlex lists this ORCID")
        if hints.company and results and hints.company.lower() not in str(results).lower():
            self.note("no ORCID record mentions the given company")


@register
class PersonWikidata(_PersonModule):
    name = "person-wikidata"
    description = "Wikidata (notable people): employers, education, official social accounts, website"
    rate_limits = {"www.wikidata.org": 0.5}
    PROPS = {"P2002": ("Twitter / X", "https://x.com/{}"), "P6634": ("LinkedIn", "https://www.linkedin.com/in/{}"),
             "P2013": ("Facebook", "https://www.facebook.com/{}"), "P2003": ("Instagram", "https://www.instagram.com/{}"),
             "P2397": ("YouTube", "https://www.youtube.com/channel/{}"), "P2037": ("GitHub", "https://github.com/{}"),
             "P7085": ("TikTok", "https://www.tiktok.com/@{}"), "P4033": ("Mastodon", "{}")}

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not (ctx.config.settings.get("contact") or "").strip():
            return False, "Wikimedia requires a contact: set settings.contact (URL or email) in the config"
        return super().available(ctx)

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        ua = {"User-Agent": f"ECHOINT/{__version__} ({ctx.config.settings['contact'].strip()})"}
        api = "https://www.wikidata.org/w/api.php"
        found = await ctx.http.get_json(api, params={"action": "wbsearchentities", "search": target, "language": "en",
                                                     "type": "item", "limit": 7, "format": "json"}, headers=ua)
        ids = [s["id"] for s in (found or {}).get("search", [])]
        if not ids:
            return
        ents = (await ctx.http.get_json(api, params={"action": "wbgetentities", "ids": "|".join(ids),
                                                     "props": "labels|descriptions|claims", "languages": "en|de",
                                                     "format": "json"}, headers=ua) or {}).get("entities", {})
        humans = []
        for qid in ids:
            e = ents.get(qid) or {}
            p31 = [c["mainsnak"].get("datavalue", {}).get("value", {}).get("id") for c in e.get("claims", {}).get("P31", [])]
            label = ((e.get("labels") or {}).get("en") or (e.get("labels") or {}).get("de") or {}).get("value", "")
            if "Q5" in p31 and name_matches(label, first, last):
                humans.append((qid, label, e))
        if len(humans) > 1:
            self.note(f"{len(humans)} notable people with this name on Wikidata - check descriptions")
        ref_ids = set()
        for _qid, _label, e in humans[:3]:
            for p in ("P108", "P69"):
                for c in e.get("claims", {}).get(p, []):
                    v = c["mainsnak"].get("datavalue", {}).get("value", {})
                    if isinstance(v, dict) and v.get("id"):
                        ref_ids.add(v["id"])
        labels = {}
        if ref_ids:
            got = await ctx.http.get_json(api, params={"action": "wbgetentities", "ids": "|".join(sorted(ref_ids)[:50]),
                                                       "props": "labels", "languages": "en|de", "format": "json"},
                                          headers=ua)
            for k, v in ((got or {}).get("entities") or {}).items():
                lab = (v.get("labels") or {})
                labels[k] = (lab.get("en") or lab.get("de") or {}).get("value", k)
        for qid, label, e in humans[:3]:
            desc = ((e.get("descriptions") or {}).get("en") or {}).get("value", "")
            conf, reasons = score(f"{label} {desc}", ctx, first, last, base="medium" if len(humans) > 1 else "high")
            url = f"https://www.wikidata.org/wiki/{qid}"
            image = next((c["mainsnak"].get("datavalue", {}).get("value") for c in e.get("claims", {}).get("P18", [])
                          if isinstance(c["mainsnak"].get("datavalue", {}).get("value"), str)), None)
            portrait = (f"https://commons.wikimedia.org/wiki/Special:FilePath/{quote(image.replace(' ', '_'))}?width=240"
                        if image else "")
            yield self.F(Kind.PROFILE, url, {"site": "Wikidata", "name": label, "description": desc,
                                             "confidence": conf, "reasons": reasons, "avatar": portrait})
            yield self.R(_person(target), "has_profile", ("profile", url), conf, "Wikidata label match")
            claims = e.get("claims", {})
            for p, rel in (("P108", "works_at"), ("P69", "educated_at")):
                for c in claims.get(p, []):
                    v = c["mainsnak"].get("datavalue", {}).get("value", {})
                    if not isinstance(v, dict) or not v.get("id"):
                        continue
                    org = labels.get(v["id"], v["id"])
                    q = c.get("qualifiers", {})
                    start = ((q.get("P580") or [{}])[0].get("datavalue", {}).get("value", {}) or {}).get("time", "")[1:5]
                    end = ((q.get("P582") or [{}])[0].get("datavalue", {}).get("value", {}) or {}).get("time", "")[1:5]
                    if rel == "works_at" and end:
                        rel = "worked_at"
                    yield self.F(Kind.ORGANIZATION, org, {"context": f"Wikidata {p}", "wikidata": v["id"]})
                    yield self.R(_person(target), rel, ("organization", org), conf, f"Wikidata {qid} {p}",
                                 start=start, end=end)
            for p, (site, fmt) in self.PROPS.items():
                for c in claims.get(p, []):
                    v = c["mainsnak"].get("datavalue", {}).get("value")
                    if isinstance(v, str) and v:
                        acc = fmt.format(v)
                        for x in self.account(target, site, acc, conf, f"Wikidata {qid} {p}",
                                              username=v if site in HANDLE_PLATFORMS else ""):
                            yield x
            for c in claims.get("P856", []):
                v = c["mainsnak"].get("datavalue", {}).get("value")
                if isinstance(v, str):
                    yield self.F(Kind.SOCIAL, v, {"site": "official website", "found_on": url})


@register
class PersonEmails(_PersonModule):
    name = "person-emails"
    description = ("Addresses at the employer's domain: name patterns ranked by the format the company's own staff "
                   "addresses use, kept when verified to exist (Gravatar, breach data, LeakCheck, Hunter)")
    rate_limits = {"api.xposedornot.com": 1.2, "leakcheck.io": 1.5}
    stage = 2   # after person-pages, so the company's own staff addresses reveal its address format

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not ctx.options.person.domain:
            return False, "needs --domain (the person's employer email domain)"
        return super().available(ctx)

    def enabled_by_options(self, options: ScanOptions) -> bool:
        return bool(options.person.domain)

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        domain = ctx.options.person.domain.lower().lstrip("@")
        if not await ctx.dns.query(domain, "MX"):
            self.note(f"{domain} has no MX records - addresses there are unlikely to exist")
        candidates = email_candidates(first, last, domain)
        site_pattern, basis = known_format(ctx, domain)
        if site_pattern:
            candidates.sort(key=lambda ap: ap[1] != site_pattern)
            self.note(f"{domain} uses the {site_pattern} format (from {basis})")
        verified: dict[str, dict] = {}
        key = ctx.config.key("hunter")
        if key and ctx.options.passive:
            # Hunter's Email Finder verifies addresses with SMTP checks against the target's mail server
            self.note("hunter email-finder skipped: it probes the target's mail server (active), and --passive is set")
            key = None
        if key:
            try:
                hf = await ctx.http.get_json("https://api.hunter.io/v2/email-finder",
                                             params={"domain": domain, "first_name": first, "last_name": last,
                                                     "api_key": key})
                d = (hf or {}).get("data") or {}
                if d.get("email"):
                    verified.setdefault(d["email"].lower(), {"pattern": "hunter", "verified_by": []})
                    verified[d["email"].lower()]["verified_by"].append(f"Hunter score {d.get('score')}")
                    if d.get("position"):
                        verified[d["email"].lower()]["position"] = d["position"]
            except SourceError as exc:
                self.note(f"hunter: {exc}")
        for addr, pattern in candidates:
            evidence = []
            digest = hashlib.md5(addr.encode()).hexdigest()
            try:
                g = await ctx.http.get_json(f"https://gravatar.com/{digest}.json", none_on=(404, 400), retries=0)
                if (g or {}).get("entry"):
                    evidence.append("Gravatar profile")
            except SourceError:
                pass
            try:
                x = await ctx.http.get_json(f"https://api.xposedornot.com/v1/check-email/{quote(addr)}",
                                            none_on=(404,), retries=1)
                if x and x.get("breaches"):
                    evidence.append("present in breach data (XposedOrNot)")
            except SourceError:
                pass
            if not evidence and candidates.index((addr, pattern)) < 4:
                try:
                    lc = await ctx.http.get_json("https://leakcheck.io/api/public", params={"check": addr},
                                                 none_on=(404,), retries=0)
                    if (lc or {}).get("success") and (lc or {}).get("found"):
                        evidence.append("present in leak data (LeakCheck)")
                except SourceError:
                    pass
            if evidence:
                v = verified.setdefault(addr, {"pattern": pattern, "verified_by": []})
                v["verified_by"] += evidence
        for addr, info in verified.items():
            # exists + follows the format the company itself uses (or two independent existence checks) = high
            strong = info["pattern"] == site_pattern or len(info["verified_by"]) > 1 or any(
                "Hunter" in e for e in info["verified_by"])
            conf = "high" if strong else "medium"
            yield self.F(Kind.EMAIL, addr, {"confidence": conf, "context": f"name pattern {info['pattern']}",
                                            "verified_by": info["verified_by"], "position": info.get("position", "")})
            yield self.R(_person(target), "has_email", ("email", addr), conf,
                         f"matches name pattern; exists per {', '.join(info['verified_by'])}")
        known = [f.value for f in ctx.results.of_kind(Kind.EMAIL)
                 if f.target is None and not is_guess(f.data) and not f.data.get("role_address")
                 and f.value.endswith("@" + domain) and person_like_email(f.value, first, last)]
        if not verified and known:
            self.note(f"no guesses: {', '.join(known[:2])} at {domain} was already found for the person")
        elif not verified:
            # nothing verified: the likeliest addresses as leads for the analyst - never evidence, never pivoted
            for rank, (addr, pattern) in enumerate(guess_addresses(first, last, domain, site_pattern, MAX_GUESSES), 1):
                probable = bool(site_pattern) and pattern == site_pattern
                if probable:
                    context = f"probable: follows the {pattern} format used at {domain} (unverified)"
                    evidence = f"built from the {pattern} format staff addresses at {domain} use ({basis}); unverified"
                else:
                    context = f"possible: a common address format ({pattern}), unverified"
                    evidence = f"guessed from the {pattern} format, one of the most common; unverified"
                yield self.F(Kind.EMAIL, addr, {"confidence": "low", "guess": "probable" if probable else "possible",
                                                "probable": probable, "pattern": pattern, "rank": rank,
                                                "context": context})
                yield self.R(_person(target), "has_email", ("email", addr), "low", evidence,
                             guess="probable" if probable else "possible")
        yield self.F(Kind.INFO, f"Address patterns tried at {domain}: {len(candidates)}, verified: {len(verified)}",
                     {"candidates": [a for a, _ in candidates],
                      "note": "unverified candidates are guesses - do not treat them as the person's address"})


MAX_GUESSES = 5   # likeliest unverified addresses listed when none could be verified
_GENERIC_LOCAL = GENERIC_LOCALS


def known_format(ctx: Context, domain: str) -> tuple[str, str]:
    """(format, basis) of the company's addresses, strongest evidence first: names printed next to staff
    addresses on its own pages, then known staff names and addresses, then the shape of its addresses."""
    from echoint.core.exposure import email_pattern

    for f in ctx.results.of_kind(Kind.INFO):
        if f.data.get("address_format") and f.data.get("domain") == domain:
            return f.data["address_format"], (f"names next to {f.data.get('staff_addresses', 'its')} staff "
                                              f"address(es) on its own pages")
    pattern = email_pattern(list(ctx.results), domain)
    if pattern:
        return pattern[0], f"{pattern[1]} known staff name(s) and address(es)"
    shape = learned_pattern(ctx, domain)
    return (shape, "staff addresses on its own pages") if shape else ("", "")


def learned_pattern(ctx: Context, domain: str) -> str:
    """The address format a company uses, from the shape of personal-looking addresses at its domain already
    found. Without names it can't tell first.last from last.first; known_format() prefers name-based evidence."""
    counts = {"first.last": 0, "f.last": 0, "first_last": 0, "first-last": 0}
    for f in ctx.results.of_kind(Kind.EMAIL):
        local, _, dom = f.value.partition("@")
        if dom != domain and not dom.endswith("." + domain):
            continue
        if local in _GENERIC_LOCAL or is_guess(f.data):
            continue
        if re.fullmatch(r"[a-z]{2,}\.[a-z]{2,}(?:-[a-z]{2,})?", local):
            counts["first.last"] += 1
        elif re.fullmatch(r"[a-z]\.[a-z]{2,}", local):
            counts["f.last"] += 1
        elif re.fullmatch(r"[a-z]{2,}_[a-z]{2,}", local):
            counts["first_last"] += 1
        elif re.fullmatch(r"[a-z]{2,}-[a-z]{2,}", local):
            counts["first-last"] += 1
    best, n = max(counts.items(), key=lambda kv: kv[1])
    return best if n else ""


_SHARED_HOSTS = ("linkedin.com", "xing.com", "facebook.com", "instagram.com", "twitter.com", "x.com", "github.com",
                 "youtube.com", "google.com", "gstatic.com", "w3.org", "schema.org", "wordpress.org")


@register
class PersonPages(_PersonModule):
    name = "person-pages"
    description = ("Read public pages naming the person (--page URLs; the employer's team/about/imprint pages): "
                   "role, organisation, linked company domains")
    timeout = 180

    @staticmethod
    def org_domains(options: ScanOptions) -> list[str]:
        from echoint.core.targets import is_domain, normalize_domain

        h = options.person
        out: list[str] = []
        for raw in [h.domain, *[e.rpartition("@")[2] for e in h.emails], h.company]:
            d = normalize_domain(raw or "") if raw and " " not in raw.strip() else ""
            if d and is_domain(d) and d not in FREE_PROVIDERS and d not in out:
                out.append(d)
        return out

    def enabled_by_options(self, options: ScanOptions) -> bool:
        h = options.person
        return bool(h.pages or [u for u in h.profiles if not classify_profile(u)] or self.org_domains(options))

    async def fetch(self, ctx: Context, url: str) -> tuple[int | None, str, str]:
        from echoint.core.http import BROWSER_UA

        try:
            resp = await ctx.http.get(url, headers={"User-Agent": BROWSER_UA,
                                                    "Accept-Language": "de-DE,de;q=0.9,en;q=0.8"},
                                      timeout=20, retries=1)
        except SourceError:
            return None, "", url
        if resp.status_code != 200 or "html" not in resp.headers.get("content-type", "html"):
            return resp.status_code, "", str(resp.url)
        return 200, resp.text[:2_000_000], str(resp.url)

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        h = ctx.options.person
        domains = self.org_domains(ctx.options)
        done: set[str] = set()
        provided = list(dict.fromkeys(h.pages + [u for u in h.profiles if not classify_profile(u)]))
        for url in provided:
            done.add(url.rstrip("/"))
            for item in await self.read(target, ctx, url, first, last, provided=True, domains=domains):
                # company domains listed next to the name (partner listings, registers) get their own
                # team/imprint pages checked too - this needs no search engine
                if isinstance(item, Relation) and item.rel == "affiliated_with" and item.dst.startswith("domain:"):
                    d = item.dst.split(":", 1)[1]
                    if d not in domains and d not in FREE_PROVIDERS:
                        domains.append(d)
                yield item
        if len(domains) > 4:
            self.note(f"checking team pages of {', '.join(domains[:4])}; skipped {', '.join(domains[4:])}")
        # staff addresses next to staff names on the employer's pages reveal its address format; only the
        # format is kept, never the other people's names or addresses
        formats: dict[str, dict[str, str]] = {}
        for d in domains[:4]:
            status, home, final = await self.fetch(ctx, f"https://{d}/")
            if not home:
                status, home, final = await self.fetch(ctx, f"https://www.{d}/")
            links = org_page_links(home, final) if home else []
            if not links:
                self.note(f"{d}: website not reachable" + (f" (HTTP {status})" if status else ""))
                continue
            org_name = site_name(home, final)  # subpages often lack og:site_name
            hits = 0
            for link in [final, *links]:
                if link.rstrip("/") in done:
                    continue
                done.add(link.rstrip("/"))
                items = await self.read(target, ctx, link, first, last, provided=False, domains=domains, employer=d,
                                        org_name=org_name, formats=formats)
                hits += bool(items)
                for item in items:
                    yield item
            if not hits:
                self.note(f"{d}: name not found on its team/about/imprint pages")
        for d, seen in formats.items():
            counts: dict[str, int] = {}
            for pattern in seen.values():
                counts[pattern] = counts.get(pattern, 0) + 1
            best, n = max(counts.items(), key=lambda kv: kv[1])
            yield self.F(Kind.INFO, f"Address format at {d}: {best} ({n} of {len(seen)} staff address(es) "
                                    f"next to their names on its own pages)",
                         {"address_format": best, "domain": d, "formats": counts, "staff_addresses": len(seen),
                          "basis": "names printed next to staff addresses on the organisation's own pages"})

    async def read(self, target: str, ctx: Context, url: str, first: str, last: str, *, provided: bool,
                   domains: list[str], employer: str | None = None, org_name: str = "",
                   formats: dict[str, dict[str, str]] | None = None) -> list:
        status, page, final = await self.fetch(ctx, url)
        out: list = []
        if not page:
            if provided and status in (404, 410):
                # the page doesn't exist (any more): no evidence of anything, only a note for the analyst
                self.note(f"{url}: HTTP {status} - page not found, not used as evidence")
            elif provided:
                why = f"HTTP {status}" if status else "unreachable"
                out.append(self.F(Kind.URL, url, {
                    "category": "mention", "confidence": "high", "evidence": "provided by analyst",
                    "note": f"not readable automatically ({why}, often bot protection) - review it in a browser"}))
                out.append(self.R(_person(target), "mentioned_on", ("url", url), "high", "provided by analyst"))
            return out
        text = page_text(page)
        mentions = find_mentions(text, first, last)
        host = (urlsplit(final).hostname or "").removeprefix("www.")
        if formats is not None and employer:
            for addr, (pattern, _) in address_formats(text, employer).items():
                formats.setdefault(employer, {})[addr] = pattern
        if not mentions:
            hints = ctx.options.person
            on_site = employer is not None or any(host == d or host.endswith("." + d) for d in domains)
            context = on_site or bool(hints.company and hint_in(text, hints.company)) or any(d in text for d in domains)
            surname = surname_mentions(text, last)
            if surname and (provided or context):
                # "Herr Mustermann" next to the company: a weak lead, never enough to attribute anything
                out.append(self.F(Kind.URL, final, {"category": "mention", "title": page_title(page), "confidence": "low",
                                                    "snippet": surname[0], "evidence": "surname only, with company context",
                                                    "note": "only the surname appears - could be a relative or namesake"}))
                out.append(self.R(_person(target), "mentioned_on", ("url", final), "low",
                                  f"surname only: {surname[0][:160]}", match="surname"))
            elif provided:
                out.append(self.F(Kind.URL, final, {"category": "mention", "confidence": "low",
                                                    "note": "the name was not found in the page text"}))
            return out
        org = org_name or site_name(page, final)
        on_employer = employer is not None or any(host == d or host.endswith("." + d) for d in domains)
        hints = ctx.options.person
        company_match = bool(hints.company and hint_in(text, hints.company))
        conf = "high" if (provided or on_employer or company_match) else "medium"
        role = next((m.role for m in mentions if m.role), "")
        # an imprint states legal roles ("Geschäftsführer: ..."); a team page describes itself ("Geschäftsleiter")
        rtype = role_type(role, final, text) if role else ""
        evidence = "provided by analyst" if provided else ("organisation's own website" if on_employer else "public page")
        photo = find_photo(page, first, last, final) if (on_employer or provided) else None
        out.append(self.F(Kind.URL, final, {
            "category": "mention", "title": page_title(page), "site": org, "role": role, "role_type": rtype,
            "snippet": mentions[0].context, "mentions": len(mentions), "confidence": conf, "evidence": evidence,
            "avatar": photo or "", "provenance": provenance(final, page)}))
        out.append(self.R(_person(target), "mentioned_on", ("url", final), conf, mentions[0].context[:180], role=role))
        if on_employer:
            out.append(self.F(Kind.ORGANIZATION, org, {"context": f"named on {final}", "role": role, "domain": host}))
            out.append(self.R(_person(target), "works_at", ("organization", org), conf if role else "medium",
                              f"named on the organisation's website {final}" + (f" as {role}" if role else "")
                              + (f" ({rtype} role)" if rtype else ""),
                              role=role, role_type=rtype))
            out.append(self.R(("organization", org), "has_domain", ("domain", host), "high", final))
        for m in mentions[:4]:
            for e in m.emails:
                if person_like_email(e, first, last):
                    out.append(self.F(Kind.EMAIL, e, {"context": f"listed next to the name on {host}", "confidence": conf}))
                    out.append(self.R(_person(target), "has_email", ("email", e), conf, f"listed on {final}"))
                else:
                    out.append(self.F(Kind.EMAIL, e, {"context": f"organisation contact listed next to the name on {host}",
                                                      "confidence": "low", "role_address": True}))
            for d in m.domains:
                if d == host or d.endswith(_SHARED_HOSTS) or "@" in d:
                    continue
                out.append(self.R(_person(target), "affiliated_with", ("domain", d), "medium",
                                  f"listed next to the name on {host}"))
        return out


@register
class PersonOfficers(_PersonModule):
    name = "person-officers"
    description = "OpenCorporates officer search: company roles (managing director, director, shareholder) with dates"
    requires_key = "opencorporates"
    rate_limits = {"api.opencorporates.com": 1.0}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        data = await ctx.http.get_json("https://api.opencorporates.com/v0.4/officers/search",
                                       params={"q": target, "api_token": self.key(ctx), "per_page": 30})
        officers = [o.get("officer") or {} for o in (((data or {}).get("results") or {}).get("officers") or [])]
        officers = [o for o in officers if name_matches(o.get("name", ""), first, last)]
        if len(officers) > 10:
            self.note(f"{len(officers)} officer records share this name - check jurisdictions and dates")
        for o in officers:
            company = o.get("company") or {}
            org = company.get("name")
            if not org:
                continue
            conf, _ = score(f"{o.get('name')} {org} {o.get('address', '')}", ctx, first, last)
            period = f"{o.get('start_date') or '?'} - {o.get('end_date') or ('present' if not o.get('inactive') else '?')}"
            yield self.F(Kind.ORGANIZATION, org, {"context": "OpenCorporates officer record",
                                                  "jurisdiction": company.get("jurisdiction_code"),
                                                  "company_number": company.get("company_number"),
                                                  "url": company.get("opencorporates_url")})
            yield self.R(_person(target), "officer_of", ("organization", org), conf,
                         f"{o.get('position') or 'officer'} {period} (OpenCorporates)",
                         position=o.get("position"), start=o.get("start_date"), end=o.get("end_date"),
                         role_type="registered", valid_from=o.get("start_date") or "", valid_to=o.get("end_date") or "")


@register
class PersonPivot(_PersonModule):
    name = "person-pivot"
    description = "Pivot on the person's emails and usernames: breaches, infostealers, accounts, GitHub, Keybase"
    stage = 3
    timeout = 900

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        from echoint.modules.pivot import PIVOT_MODULES, run_pivots

        good = {"high", "confirmed"}  # medium = name-only match: too weak to spend pivots on
        h = ctx.options.person
        pivots: list[tuple[TargetType, str]] = []
        for e in h.emails:
            pivots.append((TargetType.EMAIL, e.strip().lower()))
        for f in ctx.results.of_kind(Kind.EMAIL):
            if f.target is None and (f.data.get("confidence") in good or f.data.get("verified_by")):
                pivots.append((TargetType.EMAIL, f.value))
        for u in h.usernames:
            pivots.append((TargetType.USERNAME, u.lstrip("@")))
        for f in ctx.results.of_kind(Kind.ACCOUNT):
            if f.target is not None or f.data.get("confidence") not in good:
                continue
            handle = f.data.get("username")
            if handle and f.data.get("site") in HANDLE_PLATFORMS:
                pivots.append((TargetType.USERNAME, handle))
                yield self.R(_person(target), "has_username", ("username", handle), f.data["confidence"],
                             f"handle of {f.data.get('site')} profile {f.value}")
            elif f.data.get("site") in PROFESSIONAL:
                vanity = linkedin_vanity(f.value)
                if vanity:  # a chosen vanity name ("janedoe"), not an auto slug ("jane-doe-4b21a9")
                    pivots.append((TargetType.USERNAME, vanity))
                    yield self.R(_person(target), "has_username", ("username", vanity), "medium",
                                 f"vanity name of {f.data.get('site')} profile {f.value}")
        first, last = self.names(target)
        for f in ctx.results.of_kind(Kind.EMAIL):
            # the local part of the person's own address is often their handle elsewhere ("jane.doe", "jdoe")
            local = f.value.partition("@")[0]
            if (f.target is None and f.data.get("confidence") in good and local not in _GENERIC_LOCAL
                    and len(local) >= 4 and name_matches(local.replace(".", " ").replace("_", " "), first, last)):
                pivots.append((TargetType.USERNAME, local))
                yield self.R(_person(target), "has_username", ("username", local), "low",
                             f"local part of {f.value} - checked, but only corroborated hits count")
        if h.check_usernames:
            for u in username_candidates(first, last, limit=3):
                pivots.append((TargetType.USERNAME, u))
                yield self.R(_person(target), "has_username", ("username", u), "low", "guessed from name")
        seen, unique = set(), []
        for p in pivots:
            if p not in seen:
                seen.add(p)
                unique.append(p)
        limit = min(ctx.options.max_pivot, 12)
        if len(unique) > limit:
            self.note(f"pivoting on {limit} of {len(unique)} identifiers (--max-pivot)")
        unique = unique[:limit]
        if not unique:
            self.note("no emails or usernames to pivot on (add --email/--username/--profile or --domain)")
            return
        failures: dict[str, int] = {}
        modules = dict(PIVOT_MODULES)
        modules[TargetType.EMAIL] = ["email-intel", *modules[TargetType.EMAIL]]
        async for item in run_pivots(ctx, unique, modules, failures):
            yield item
        self.note(f"pivoted on {len(unique)} identifier(s)" + (f"; failures: {failures}" if failures else ""))
