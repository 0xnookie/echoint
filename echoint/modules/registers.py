"""Official registers: dated, authoritative company and officer facts.

- UK Companies House (free key): officer appointments with appointed_on / resigned_on, company officers
- GLEIF (free, no key): Legal Entity Identifiers, register IDs and direct parent companies
- Dutch KVK Handelsregister Zoeken v2 (paid key): KVK numbers for Dutch entities
- SEC EDGAR full-text search (free, needs a contact in settings.contact): people named in US filings

Personal details registers publish (dates of birth, home addresses) are not kept.
"""

from __future__ import annotations

import base64
import re
import time
from typing import AsyncIterator

from echoint import __version__
from echoint.core.http import SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType
from echoint.core.names import name_matches, split_name
from echoint.modules.base import Context, Module, register

CH = "https://api.company-information.service.gov.uk"
GLEIF = "https://api.gleif.org/api/v1"
_FOREIGN_SUFFIX = re.compile(r"\b(?:B\.?V\.?|N\.?V\.?)$")


def org_names(ctx: Context, jurisdiction: str | None = None) -> list[str]:
    """Legal names found so far (org-profile, employees) plus --org, optionally for one jurisdiction."""
    out = []
    if ctx.options.org_name:
        out.append(ctx.options.org_name.strip())
    for f in ctx.results.of_kind(Kind.ORGANIZATION):
        legal = f.data.get("legal_name")
        if legal and (jurisdiction is None or f.data.get("jurisdiction") in (jurisdiction, None, "")):
            out.append(legal)
        elif jurisdiction == "nl" and _FOREIGN_SUFFIX.search(f.value):
            out.append(f.value)   # a Dutch entity linked from the site ("Example B.V.")
    return list(dict.fromkeys(out))[:5]


def _ch_headers(ctx: Context) -> dict[str, str]:
    token = base64.b64encode(f"{ctx.config.key('companies_house')}:".encode()).decode()
    return {"Authorization": f"Basic {token}", "Accept": "application/json"}


def _same_company(a: str, b: str) -> bool:
    norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower().replace("limited", "ltd"))  # noqa: E731
    return norm(a) == norm(b)


@register
class CompaniesHouseOfficer(Module):
    name = "companies-house"
    description = "UK Companies House: the person's officer appointments with appointment and resignation dates"
    targets = (TargetType.PERSON,)
    category = "registers"
    requires_key = "companies_house"
    rate_limits = {"api.company-information.service.gov.uk": 0.6}   # 600 requests / 5 min

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last, _ = split_name(target)
        hdr = _ch_headers(ctx)
        found = await ctx.http.get_json(f"{CH}/search/officers", params={"q": target, "items_per_page": 30}, headers=hdr)
        officers = [o for o in (found or {}).get("items", []) if name_matches(o.get("title", ""), first, last)]
        if len(officers) > 5:
            self.note(f"{len(officers)} UK officer records share this name - compare companies and dates")
        hints = ctx.options.person
        for o in officers[:5]:
            link = ((o.get("links") or {}).get("self") or "")
            if not link.startswith("/officers/"):
                continue
            apps = await ctx.http.get_json(f"{CH}{link}", params={"items_per_page": 50}, headers=hdr) or {}
            for a in apps.get("items", []):
                to = a.get("appointed_to") or {}
                company = to.get("company_name")
                if not company:
                    continue
                hint = bool(hints.company and hints.company.lower() in company.lower())
                conf = "high" if hint else ("medium" if len(officers) == 1 else "low")
                start, end = a.get("appointed_on") or "", a.get("resigned_on") or ""
                role = (a.get("officer_role") or "officer").replace("-", " ")
                yield self.F(Kind.ORGANIZATION, company, {
                    "context": "UK Companies House", "jurisdiction": "gb", "register": f"Companies House {to.get('company_number', '')}",
                    "company_status": to.get("company_status"),
                    "url": f"https://find-and-update.company-information.service.gov.uk/company/{to.get('company_number', '')}"})
                yield self.R(("person", target), "officer_of", ("organization", company), conf,
                             f"{role} {start or '?'} - {end or 'present'} (Companies House)", role=role,
                             role_type="registered", valid_from=start, valid_to=end,
                             status="former" if end else "current")


@register
class CompaniesHouseCompany(Module):
    name = "companies-house-company"
    description = "UK Companies House: officers of the organisation behind the domain (dated appointments)"
    targets = (TargetType.DOMAIN,)
    category = "registers"
    requires_key = "companies_house"
    stage = 2
    rate_limits = {"api.company-information.service.gov.uk": 0.6}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        hdr = _ch_headers(ctx)
        names = org_names(ctx, "gb")
        if not names:
            self.note("no UK legal entity known - run org-profile or pass --org")
            return
        for name in names:
            res = await ctx.http.get_json(f"{CH}/search/companies", params={"q": name, "items_per_page": 10}, headers=hdr)
            match = next((c for c in (res or {}).get("items", []) if _same_company(c.get("title", ""), name)), None)
            if not match:
                continue
            number = match.get("company_number")
            yield self.F(Kind.ORGANIZATION, name, {"jurisdiction": "gb", "register": f"Companies House {number}",
                                                   "company_status": match.get("company_status"),
                                                   "incorporated": match.get("date_of_creation")})
            yield self.R(("organization", name), "registered_as", ("registration", f"Companies House {number}"), "high",
                         "Companies House search (exact name)", valid_from=match.get("date_of_creation") or "")
            offs = await ctx.http.get_json(f"{CH}/company/{number}/officers", params={"items_per_page": 50}, headers=hdr)
            for o in (offs or {}).get("items", []):
                pname = _ch_person(o.get("name", ""))
                if not pname:
                    continue
                start, end = o.get("appointed_on") or "", o.get("resigned_on") or ""
                role = (o.get("officer_role") or "officer").replace("-", " ")
                yield self.F(Kind.PERSON, pname, {
                    "role": role, "role_type": "registered", "organization": name,
                    "status": "former" if end else "current",
                    "status_basis": f"Companies House: {'resigned ' + end if end else 'appointed ' + start}",
                    "first_seen": start[:7], "last_seen": end[:7] if end else time.strftime("%Y-%m"), "confidence": "high",
                    "context": f"{'former' if end else 'current'} staff · Companies House"})
                yield self.R(("person", pname), "officer_of" if not end else "worked_at", ("organization", name), "high",
                             f"{role} {start} - {end or 'present'} (Companies House)", role=role, role_type="registered",
                             valid_from=start, valid_to=end, status="former" if end else "current")


def _ch_person(raw: str) -> str:
    """'DOE, Jane Mary' -> 'Jane Mary Doe'; corporate officers are skipped."""
    if "," not in raw:
        return ""
    last, _, first = raw.partition(",")
    return f"{first.strip().title()} {last.strip().title()}".strip()


@register
class Gleif(Module):
    name = "gleif"
    description = "GLEIF (free): Legal Entity Identifier, register ID and direct parent of the organisation"
    targets = (TargetType.DOMAIN,)
    category = "registers"
    stage = 2
    rate_limits = {"api.gleif.org": 0.5}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        names = org_names(ctx)
        if not names:
            self.note("no legal entity known - run org-profile or pass --org")
            return
        for name in names:
            data = await ctx.http.get_json(f"{GLEIF}/lei-records", params={"filter[entity.legalName]": name, "page[size]": 5})
            records = [r for r in (data or {}).get("data", [])
                       if _same_company(((r.get("attributes") or {}).get("entity") or {}).get("legalName", {}).get("name", ""), name)]
            if not records:
                continue
            rec = records[0]
            ent = rec["attributes"]["entity"]
            lei = rec.get("id")
            yield self.F(Kind.ORGANIZATION, name, {
                "lei": lei, "lei_status": rec["attributes"].get("registration", {}).get("status"),
                "entity_status": ent.get("status"), "register_id": ent.get("registeredAs"),
                "jurisdiction": (ent.get("jurisdiction") or "").lower(),
                "city": (ent.get("legalAddress") or {}).get("city"), "context": "GLEIF LEI record"})
            yield self.R(("organization", name), "registered_as", ("registration", f"LEI {lei}"), "high", "GLEIF")
            try:
                parent = await ctx.http.get_json(f"{GLEIF}/lei-records/{lei}/direct-parent")
            except SourceError:
                parent = None
            pent = ((parent or {}).get("data") or {}).get("attributes", {}).get("entity", {})
            pname = (pent.get("legalName") or {}).get("name")
            if pname:
                yield self.F(Kind.ORGANIZATION, pname, {"context": "direct parent per GLEIF",
                                                        "lei": parent["data"].get("id")})
                yield self.R(("organization", name), "part_of", ("organization", pname), "high",
                             "GLEIF direct-parent relationship record")


@register
class Kvk(Module):
    name = "kvk"
    description = "Dutch KVK Handelsregister (paid key): KVK numbers of the Dutch entities behind the domain"
    targets = (TargetType.DOMAIN,)
    category = "registers"
    requires_key = "kvk"
    stage = 2
    rate_limits = {"api.kvk.nl": 0.2}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        names = org_names(ctx, "nl")
        if not names:
            self.note("no Dutch legal entity known - run org-profile or pass --org")
            return
        for name in names:
            data = await ctx.http.get_json("https://api.kvk.nl/api/v2/zoeken", params={"naam": name, "resultatenPerPagina": 10},
                                           headers={"apikey": ctx.config.key("kvk") or ""})
            for r in (data or {}).get("resultaten", []):
                if not _same_company(r.get("naam", ""), name) or not r.get("kvkNummer"):
                    continue
                kvk = r["kvkNummer"]
                addr = r.get("adres") or {}
                city = ((addr.get("binnenlandsAdres") or {}).get("plaats")) or addr.get("plaats") or ""
                yield self.F(Kind.ORGANIZATION, name, {"jurisdiction": "nl", "register": f"KVK {kvk}", "kvk_type": r.get("type"),
                                                       "city": city, "context": "KVK Handelsregister"})
                yield self.R(("organization", name), "registered_as", ("registration", f"KVK {kvk}"), "high",
                             "KVK Handelsregister Zoeken (exact name)")
                break
        self.note("KVK Zoeken lists entities only; officers need a paid KVK extract")


@register
class SecEdgar(Module):
    name = "sec-edgar"
    description = "SEC EDGAR full-text search (free): US filings naming the person, e.g. insider reports (needs settings.contact)"
    targets = (TargetType.PERSON,)
    category = "registers"
    rate_limits = {"efts.sec.gov": 0.2}

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not (ctx.config.settings.get("contact") or "").strip():
            return False, "the SEC requires a contact in the User-Agent: set settings.contact in the config"
        return super().available(ctx)

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last, _ = split_name(target)
        ua = f"echoint/{__version__} {ctx.config.settings['contact'].strip()}"
        data = await ctx.http.get_json("https://efts.sec.gov/LATEST/search-index", params={"q": f'"{target}"'},
                                       headers={"User-Agent": ua, "Accept": "application/json"})
        hits = ((data or {}).get("hits") or {}).get("hits") or []
        companies: dict[str, dict] = {}
        for h in hits[:100]:
            src = h.get("_source") or {}
            names = [re.sub(r"\s*\(.*$", "", n).strip() for n in src.get("display_names") or []]
            if not any(name_matches(n, first, last) for n in names):
                continue   # only filings where the person is a named filer (reporting owner), not a text mention
            for n in names:
                if name_matches(n, first, last) or not n:
                    continue
                c = companies.setdefault(n, {"forms": set(), "dates": []})
                c["forms"].add(src.get("form") or src.get("file_type") or "")
                c["dates"].append(src.get("file_date") or "")
        if not hits:
            self.note("no SEC filings name this person")
        hint = (ctx.options.person.company or "").lower()
        for company, c in companies.items():
            dates = sorted(d for d in c["dates"] if d)
            conf = "high" if hint and hint in company.lower() else "medium"
            yield self.F(Kind.ORGANIZATION, company, {"context": "SEC EDGAR filer", "jurisdiction": "us"})
            yield self.R(("person", target), "named_in_filings_of", ("organization", company), conf,
                         f"SEC filings {', '.join(sorted(f for f in c['forms'] if f))} "
                         f"{dates[0] if dates else '?'} - {dates[-1] if dates else '?'}",
                         forms=sorted(f for f in c["forms"] if f), valid_from=dates[0] if dates else "",
                         valid_to=dates[-1] if dates else "")
