"""Company people: who works (or worked) at an organisation, from public sources only.

- the organisation's own team / about / imprint pages (current staff, with roles and portraits)
- archived versions of those pages (Wayback Machine): names that disappeared are *former* staff
- LinkedIn / XING profile titles via a search API ("Name - Role - ACME | LinkedIn"), never by logging in
- public members of the organisation's GitHub org (verified by the org's website field)

Every person is a lead with a confidence, a current/former status and first/last-seen dates.
"""

from __future__ import annotations

import re
import time
from typing import AsyncIterator
from urllib.parse import quote

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType
from echoint.core.names import parse_professional_title, split_name
from echoint.core.pages import extract_people, find_photo, org_page_links, page_text, page_title, site_name
from echoint.core.search import has_search, web_search
from echoint.modules.base import Context, Module, register

CDX = "https://web.archive.org/cdx/search/cdx"
FORMER_RE = re.compile(r"\b(?:ex[-\s]|former(?:ly)?|previously|ehemals|ehemalige[rn]?|früher|bis\s+\d{4}|alumni?)\b", re.I)


LEGAL_RE = re.compile(r"(?<![\w.])((?:[A-ZÄÖÜ0-9][\w&.'\-]*\s){0,4}?[\wÄÖÜäöü][\w&.'\-]*\s"
                      r"(?:GmbH & Co\. KG|gGmbH|GmbH|AG|UG(?: \(haftungsbeschränkt\))?|KG|SE|e\.\s?V\.|Ltd\.?|LLC|"
                      r"Inc\.?|S\.A\.|B\.V\.|S\.r\.l\.|plc))(?![\w])")
_LEAD_WORDS = {"die", "der", "das", "den", "dem", "the", "wir", "von", "bei", "für", "fur", "mit", "und", "and",
               "of", "by", "at", "©", "copyright", "impressum", "imprint", "sind", "ist", "is", "are"}
_GENERIC_TITLES = {"home", "startseite", "willkommen", "welcome", "index", "start", "homepage"}


def org_name(page: str, url: str, domain: str) -> str:
    """Organisation name: legal entity named on the page, og:site_name / title, else the domain label."""
    counts: dict[str, int] = {}
    for m in LEGAL_RE.finditer(page_text(page)):
        words = m.group(1).split()
        while len(words) > 2 and (words[0].lower() in _LEAD_WORDS or words[0].isdigit()):  # "© 2026 Globex Ltd"
            words = words[1:]
        name = " ".join(words)
        if len(name) <= 60 and words[0].lower() not in _LEAD_WORDS:
            counts[name] = counts.get(name, 0) + 1
    if counts:
        return max(counts.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]
    name = site_name(page, url)
    if name and name.lower().removeprefix("www.") != domain and name.lower() not in _GENERIC_TITLES:
        return name
    title = page_title(page)
    if title and len(title) <= 40 and title.lower() not in _GENERIC_TITLES:
        return title
    return domain.split(".")[0].capitalize()


def _ym(ts: str) -> str:
    return f"{ts[:4]}-{ts[4:6]}" if len(ts) >= 6 else ts


class _People:
    """Merge sightings of the same person across sources."""

    def __init__(self) -> None:
        self.p: dict[str, dict] = {}

    def add(self, name: str, *, role: str = "", when: str = "", current: bool | None = None, source: str,
            url: str = "", conf: str = "medium", **extra) -> None:
        key = " ".join(name.lower().split())
        e = self.p.setdefault(key, {"name": name, "roles": [], "first_seen": when, "last_seen": when, "current": None,
                                    "sources": [], "urls": [], "conf": conf, "extra": {}})
        if role and role not in e["roles"]:
            e["roles"].append(role)
        if when:
            e["first_seen"] = min(filter(None, [e["first_seen"], when]))
            e["last_seen"] = max(filter(None, [e["last_seen"], when]))
        if current is True:
            e["current"] = True
        elif current is False and e["current"] is None:
            e["current"] = False
        if source not in e["sources"]:
            e["sources"].append(source)
        if url and url not in e["urls"]:
            e["urls"].append(url)
        if {"low": 0, "medium": 1, "high": 2}[conf] > {"low": 0, "medium": 1, "high": 2}[e["conf"]]:
            e["conf"] = conf
        for k, v in extra.items():
            e["extra"].setdefault(k, v)


@register
class Employees(Module):
    name = "employees"
    description = ("Who works / worked at the organisation: team & imprint pages, archived team pages (former staff), "
                   "LinkedIn/XING titles via search API, GitHub org members")
    targets = (TargetType.DOMAIN,)
    category = "people"
    timeout = 360
    rate_limits = {"web.archive.org": 1.0, "api.github.com": 1.0}

    async def fetch(self, ctx: Context, url: str) -> tuple[str, str]:
        try:
            resp = await ctx.http.get(url, headers={"User-Agent": BROWSER_UA, "Accept-Language": "de,en;q=0.8"},
                                      timeout=20, retries=1)
        except SourceError:
            return "", url
        if resp.status_code != 200 or "html" not in resp.headers.get("content-type", "html"):
            return "", str(resp.url)
        return resp.text[:2_000_000], str(resp.url)

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        people = _People()
        org = (ctx.options.org_name or "").strip()
        today = time.strftime("%Y-%m")
        team_urls: list[str] = []

        # 1) the organisation's own pages, live (skipped with --passive)
        if not ctx.options.passive:
            home, final = await self.fetch(ctx, f"https://{domain}/")
            if not home:
                home, final = await self.fetch(ctx, f"https://www.{domain}/")
            if home:
                org = org or org_name(home, final, domain)
                pages = {final: (home, final)}
                for link in org_page_links(home, final, limit=10):
                    if link not in pages:
                        pages[link] = await self.fetch(ctx, link)
                for page, url in pages.values():
                    found = extract_people(page_text(page)) if page else []
                    if found:
                        team_urls.append(url)
                    for name, role in found:
                        first, last, _ = split_name(name)
                        photo = find_photo(page, first, last, url) or ""
                        people.add(name, role=role, when=today, current=True, source="team page", url=url,
                                   conf="high", avatar=photo)
        org = org or domain.split(".")[0].capitalize()

        # 2) archived team pages: who was listed before (former staff) and since when (current staff)
        candidates = team_urls or [f"{domain}/{p}" for p in ("team", "ueber-uns", "about", "about-us", "impressum", "imprint")]
        snapshots = 0
        for url in candidates[:4]:
            try:
                rows = (await ctx.http.get_json(CDX, params={
                    "url": url.split("://", 1)[-1], "output": "json", "fl": "timestamp,original",
                    "filter": "statuscode:200", "collapse": "timestamp:4"}, timeout=40, retries=1) or [])[1:]
            except SourceError:
                continue
            for ts, original in list(reversed(rows))[:6]:  # newest year first, up to 6 years back
                page, _ = await self.fetch(ctx, f"https://web.archive.org/web/{ts}id_/{original}")
                if not page:
                    continue
                snapshots += 1
                for name, role in extract_people(page_text(page)):
                    people.add(name, role=role, when=_ym(ts), source="archived team page",
                               url=f"https://web.archive.org/web/{ts}/{original}", conf="medium")
        if snapshots:
            self.note(f"compared {snapshots} archived team page snapshot(s)")

        # 3) LinkedIn / XING profile titles via a search API (no login, no scraping of LinkedIn itself)
        if has_search(ctx, ctx.options.scrape_search):
            for site in ("linkedin.com/in", "xing.com/profile"):
                results, problems = await web_search(ctx, f'site:{site} "{org}"', 20,
                                                     allow_scrape=ctx.options.scrape_search,
                                                     relevant=lambda r: org.lower() in r.text.lower())
                for r in results:
                    parsed = parse_professional_title(r.title, r.snippet)
                    name = parsed.get("name", "")
                    if len(name.split()) < 2 or len(name) > 60:
                        continue
                    employer = parsed.get("employer") or parsed.get("employer_or_headline") or ""
                    former = bool(FORMER_RE.search(f"{r.title} {r.snippet}")) and org.lower() not in employer.lower()
                    current = org.lower() in employer.lower() and not former
                    people.add(name, role=parsed.get("role", ""), when=today if current else "", current=current if (current or former) else None,
                               source="LinkedIn" if "linkedin" in site else "XING", url=r.url, conf="medium",
                               profile=r.url)
                if problems:
                    self.note("; ".join(problems)[:200])
        else:
            self.note("no search API configured - LinkedIn/XING employee dorks skipped (team pages and archives still used)")

        # 4) public members of the organisation's GitHub org (org verified by its website field)
        try:
            async for item in self.github_members(domain, ctx, people):
                yield item
        except SourceError as exc:
            self.note(f"github: {exc}")

        # 5) emit people. "former" needs positive evidence: an ex-/former profile title, or being listed on an
        #    archived team page but not on today's team page (which was read successfully). Age alone never is.
        live_read = bool(team_urls)
        if not people.p:
            self.note("no staff found on the website, its archives or search results")
            return
        yield self.F(Kind.ORGANIZATION, org, {"domain": domain, "context": "employer of listed people"})
        yield self.R(("organization", org), "has_domain", ("domain", domain), "high", "organisation website")
        n_cur = n_former = 0
        for e in people.p.values():
            current, basis = e["current"], ""
            if current is True:
                basis = ("listed on today's team page" if "team page" in e["sources"] else
                         "member of the GitHub org" if "GitHub org" in e["sources"] else "profile title names the employer")
            elif current is False:
                basis = "profile title marks former employment (ex-/former/ehemals)"
            elif "archived team page" in e["sources"] and live_read:
                current, basis = False, f"on archived team pages until {e['last_seen']}, not on today's team page"
            else:
                basis = (f"last seen {e['last_seen']} on an archived page; today's team page wasn't read"
                         if e["last_seen"] else "profile doesn't say whether the employment is current")
            status = "current" if current else "former" if current is False else "unknown"
            n_cur += status == "current"
            n_former += status == "former"
            role = e["roles"][0] if e["roles"] else ""
            data = {"role": role, "roles": e["roles"][:4], "status": status, "organization": org,
                    "first_seen": e["first_seen"], "last_seen": e["last_seen"], "confidence": e["conf"],
                    "status_basis": basis,
                    "context": f"{status} staff · {', '.join(e['sources'])}", "evidence_urls": e["urls"][:5]}
            if e["extra"].get("avatar"):
                data["avatar"] = e["extra"]["avatar"]
            if e["extra"].get("profile"):
                data["profile"] = e["extra"]["profile"]
            yield self.F(Kind.PERSON, e["name"], data)
            rel = "works_at" if status != "former" else "worked_at"
            as_of = (e["last_seen"] if status != "current" else
                     f"since {e['first_seen']}" if e["first_seen"] and e["first_seen"] < today else today)
            yield self.R(("person", e["name"]), rel, ("organization", org), e["conf"] if status != "unknown" else "low",
                         f"{', '.join(e['sources'])}" + (f" ({role})" if role else ""), role=role, as_of=as_of,
                         status=status, status_basis=basis)
        self.note(f"{len(people.p)} people: {n_cur} current, {n_former} former")

    async def github_members(self, domain: str, ctx: Context, people: _People) -> AsyncIterator[Finding | Relation]:
        headers = {"Accept": "application/vnd.github+json"}
        if key := ctx.config.key("github"):
            headers["Authorization"] = f"Bearer {key}"
        label = domain.split(".")[0]
        found = await ctx.http.get_json("https://api.github.com/search/users",
                                        params={"q": f"{label} type:org", "per_page": 5}, headers=headers)
        for cand in (found or {}).get("items", []):
            org = await ctx.http.get_json(f"https://api.github.com/orgs/{cand['login']}", headers=headers)
            site = f"{(org or {}).get('blog') or ''} {(org or {}).get('email') or ''}".lower()
            if domain not in site:
                continue
            members = await ctx.http.get_json(f"https://api.github.com/orgs/{cand['login']}/public_members",
                                              params={"per_page": 100}, headers=headers) or []
            for m in members[:40]:
                user = await ctx.http.get_json(f"https://api.github.com/users/{quote(m['login'])}", headers=headers) or {}
                name = (user.get("name") or "").strip()
                url = f"https://github.com/{m['login'].lower()}"
                yield self.F(Kind.ACCOUNT, url, {"site": "GitHub", "username": m["login"], "name": name,
                                                 "avatar": user.get("avatar_url"), "evidence": f"public member of github.com/{cand['login']}"})
                if name and len(name.split()) >= 2:
                    people.add(name, when=time.strftime("%Y-%m"), current=True, source="GitHub org", url=url, conf="medium")
                    yield self.R(("person", name), "has_account", ("account", url), "high", f"GitHub org {cand['login']}")
            self.note(f"GitHub org {cand['login']}: {len(members)} public member(s)")
            return
