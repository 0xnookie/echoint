"""National company registers beyond the UK and the Netherlands.

- Germany: Handelsregister portal (free, no API; at most 30 requests an hour, the portal allows 60)
- France: Recherche d'entreprises (free, no key) - SIREN, status, officers; also a person's officer roles
- Norway: Brønnøysund registers (free, no key) - org number, capital, website, roles
- Finland: PRH / YTJ open data (free, no key) - business ID, status, names over time (no officers)
- Czech Republic: ARES and the public register (free, no key) - IČO, file number, boards with dates
- Switzerland: Zefix (free credentials on request) - UID, purpose, capital, auditors, people from SOGC notices
- OpenCorporates (key; 50 requests a day on the free tier) - company records and dated officers worldwide

Each company is only looked up in registers of the countries it can belong to (stated jurisdiction, VAT ID,
legal form, the website's TLD, or --country). Registers publish people's birth dates and home addresses;
only names and roles are kept.
"""

from __future__ import annotations

import base64
import re
import time
from typing import AsyncIterator
from urllib.parse import quote, urljoin, urlsplit

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType
from echoint.core.names import name_matches, split_name
from echoint.modules.base import Context, Module, register
from echoint.modules.registers import (
    Company,
    companies,
    companies_in,
    core_name,
    jurisdictions_of,
    matches_company,
)

FR_API = "https://recherche-entreprises.api.gouv.fr/search"
NO_API = "https://data.brreg.no/enhetsregisteret/api"
FI_API = "https://avoindata.prh.fi/opendata-ytj-api/v3/companies"
CZ_API = "https://ares.gov.cz/ekonomicke-subjekty-v-be/rest"
ZEFIX = "https://www.zefix.admin.ch/ZefixPublicREST/api/v1"
OC = "https://api.opencorporates.com/v0.4"


def _title(text: str) -> str:
    """'KLAUS-DIETER' -> 'Klaus-Dieter'; mixed-case names stay as written."""
    text = " ".join((text or "").split())
    return text.title() if text.isupper() or text.islower() else text


def person_name(given: str, family: str) -> str:
    """First given name and family name: registers list every given name ('GUILLAUME MARIE' -> 'Guillaume')."""
    first = (given or "").split()
    return " ".join(x for x in (_title(first[0]) if first else "", _title(family)) if x)


def _host(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "http://" + url
    return (urlsplit(url).hostname or "").lower().removeprefix("www.")


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text or "")


class _RegisterModule(Module):
    category = "registers"
    targets = (TargetType.DOMAIN, TargetType.ORGANIZATION)
    stage = 2   # after org-profile, whose imprint names the legal entity and its register entry
    jurisdiction = ""

    def available(self, ctx: Context) -> tuple[bool, str]:
        ok, why = super().available(ctx)
        if ok and self.jurisdiction and ctx.target_type is TargetType.ORGANIZATION and ctx.main_target:
            where = jurisdictions_of(ctx, Company(ctx.main_target))
            if where and self.jurisdiction not in where:
                return False, f"not a {self.jurisdiction.upper()} company (legal form or --country: " \
                              f"{', '.join(sorted(where)).upper()})"
        return ok, why

    def candidates(self, ctx: Context) -> list[Company]:
        found = companies_in(ctx, self.jurisdiction)
        if not found:
            known = companies(ctx)
            if not known:
                self.note("no legal entity known - run org-profile or pass --org")
            elif not any(jurisdictions_of(ctx, c) for c in known):
                self.note(f"country of {known[0].name} unknown - pass --country {self.jurisdiction} if it is "
                          f"registered in {self.jurisdiction.upper()}")
        return found[:3]

    def company(self, company: Company, data: dict, registration: str, evidence: str,
                valid_from: str = "") -> list[Finding | Relation]:
        data = {k: v for k, v in data.items() if v not in (None, "", [], {})}
        data.setdefault("jurisdiction", self.jurisdiction)
        return [self.F(Kind.ORGANIZATION, company.name, data),
                self.R(("organization", company.name), "registered_as", ("registration", registration), "high",
                       evidence, valid_from=valid_from or "")]

    def officer(self, company: str, name: str, role: str, source: str, *, kind: str = "person", start: str = "",
                end: str = "", former: bool = False, conf: str = "high") -> list[Finding | Relation]:
        """A registered role: a person (or a company, e.g. an auditor) and the company it serves."""
        name, role = " ".join(name.split()), (" ".join((role or "").split()) or "officer")
        if not name:
            return []
        start, end = (start or "")[:10], (end or "")[:10]
        former = former or bool(end)
        period = f" {start or '?'} - {end or ('present' if not former else '?')}" if (start or end) else ""
        evidence = f"{role}{period} ({source})"
        if kind != "person":
            return [self.F(Kind.ORGANIZATION, name, {"context": f"{role} of {company} ({source})"}),
                    self.R(("organization", name), "officer_of", ("organization", company), conf, evidence,
                           role=role, role_type="registered", valid_from=start, valid_to=end,
                           status="former" if former else "current")]
        status = "former" if former else "current"
        basis = f"{source}: " + (f"left {end}" if end else "no longer registered" if former else
                                 f"since {start}" if start else "registered")
        return [self.F(Kind.PERSON, name, {
                    "role": role, "role_type": "registered", "organization": company, "status": status,
                    "status_basis": basis, "first_seen": start[:7], "last_seen": end[:7] if end else
                    ("" if former else time.strftime("%Y-%m")), "confidence": conf,
                    "context": f"{status} officer · {source}"}),
                self.R(("person", name), "worked_at" if former else "officer_of", ("organization", company), conf,
                       evidence, role=role, role_type="registered", valid_from=start, valid_to=end, status=status)]


# -- Germany ----------------------------------------------------------------------------------------

class _PortalStop(Exception):
    """The Handelsregister portal can't be used any further in this scan."""


@register
class Handelsregister(_RegisterModule):
    name = "handelsregister"
    description = ("German Handelsregister (handelsregister.de, free, no API): register entry, seat and status; officers, "
                   "capital and purpose from the structured extract (SI) when the portal serves it. At most 30 "
                   "requests an hour (settings.handelsregister_per_hour), the portal allows 60")
    jurisdiction = "de"
    timeout = 300
    PACE = 3.5   # seconds between portal requests: faster clients get blocked
    rate_limits = {"www.handelsregister.de": PACE}
    HEADERS = {"User-Agent": BROWSER_UA, "Accept-Language": "de-DE,de;q=0.9,en;q=0.5",
               "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}

    def budget(self, ctx: Context):
        from echoint.core.budget import HourlyBudget, state_dir

        per_hour = min(55, int(ctx.config.settings.get("handelsregister_per_hour") or 30))
        return HourlyBudget("handelsregister", per_hour, state_dir(ctx.config.settings))

    async def request(self, ctx: Context, budget, method: str, url: str, referer: str = "", data: dict | None = None):
        if not budget.take(1):
            raise _PortalStop(f"hourly budget of {budget.per_hour} portal requests used up; next free at "
                              f"{time.strftime('%H:%M', time.localtime(budget.free_at()))}")
        headers = dict(self.HEADERS)
        if referer:
            headers.update({"Referer": referer, "Origin": "https://www.handelsregister.de"})
        try:
            resp = await ctx.http.request(method, url, data=data, headers=headers, timeout=60, retries=0)
        except SourceError as exc:
            raise _PortalStop(f"portal: {exc}") from exc
        if resp.status_code != 200:
            raise _PortalStop(f"portal answered HTTP {resp.status_code}")
        return resp

    async def search(self, ctx: Context, budget, company: Company):
        from echoint.core.handelsregister import (
            BASE,
            court_option,
            form_data,
            parse_forms,
            parse_results,
            portal_error,
            split_register,
        )

        # start at the root: its redirect sets the session cookie that pins later form posts to one server
        home = await self.request(ctx, budget, "GET", f"{BASE}/")
        navi = parse_forms(home.text).get("naviForm")
        if not navi:
            raise _PortalStop("portal layout changed (no navigation form)")
        adv = await self.request(ctx, budget, "POST", urljoin(str(home.url), navi["action"]), str(home.url),
                                 form_data(navi, **{"naviForm:erweiterteSucheLink": "naviForm:erweiterteSucheLink"}))
        form = parse_forms(adv.text).get("form")
        if not form:
            raise _PortalStop("portal layout changed (no search form)")
        art, number = split_register(company.register_number)
        # 100 rows: a name search also lists subsidiaries and companies with the name in their history
        fields = {"form:schlagwortOptionen": "1", "form:ergebnisseProSeite_input": "100"}
        if art and number:
            # the register number from the imprint pins the entry; the name may differ (renamed, short form)
            fields.update({"form:schlagwoerter": "", "form:registerArt_input": art, "form:registerNummer": number})
            court = court_option(form["selects"].get("form:registergericht_input", []), company.register_court)
            if court:
                fields["form:registergericht_input"] = court
        else:
            fields["form:schlagwoerter"] = core_name(company.name)   # all words must appear in the name
        button = next((s for s in form["submits"] if "btnSuche" in s[0]), form["submits"][0] if form["submits"] else None)
        if button:
            fields[button[0]] = button[1]
        res = await self.request(ctx, budget, "POST", urljoin(str(adv.url), form["action"]), str(adv.url),
                                 form_data(form, **fields))
        if err := portal_error(res.text):
            raise _PortalStop(f"portal: {err}")
        hits = parse_results(res.text)
        if art and number:
            matches = [h for h in hits if split_register(h.register) == (art, number)]
            basis = "register number from the imprint"
        else:
            matches = [h for h in hits if matches_company(h.name, company.name)]
            basis = "exact name"
            if not matches and len(hits) >= 100:
                self.note(f"{company.name}: more than 100 register entries contain '{core_name(company.name)}' - "
                          f"scan its domain so the imprint's register number pins the entry")
        matches.sort(key=lambda h: not h.active)
        if len([h for h in matches if h.active]) > 1:
            self.note(f"{company.name}: {len(matches)} register entries match - "
                      f"{', '.join(f'{h.court} {h.register}' for h in matches[:4])}")
        return (matches[0] if matches else None), res.text, str(res.url), basis

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        from echoint.core.handelsregister import form_data, parse_forms, parse_si, portal_error

        wanted = self.candidates(ctx)[:2]
        if not wanted:
            return
        budget = self.budget(ctx)
        for company in wanted:
            if budget.remaining() < 3:
                self.note(f"Handelsregister skipped for {company.name}: hourly budget of {budget.per_hour} requests "
                          f"used up; next lookup possible at "
                          f"{time.strftime('%H:%M', time.localtime(budget.free_at(3)))}")
                return
            try:
                hit, page, url, basis = await self.search(ctx, budget, company)
            except _PortalStop as exc:
                self.note(str(exc))
                return
            if hit is None:
                self.note(f"{company.name}: no matching Handelsregister entry")
                continue
            registration = f"{hit.court} {hit.register}".strip()
            for item in self.company(company, {
                    "register": registration, "register_court": hit.court, "register_number": hit.register,
                    "registered_name": hit.name, "seat": hit.seat, "state": hit.state,
                    "company_status": "active" if hit.active else hit.status,
                    "context": "German Handelsregister", "url": "https://www.handelsregister.de/"},
                    registration, f"Handelsregister search ({basis})"):
                yield item
            if not hit.active:
                self.note(f"{company.name}: register status '{hit.status}'")
            if "SI" not in hit.documents:
                continue
            link_id, extra = hit.documents["SI"]
            results = parse_forms(page).get("ergebnissForm")
            if not results:
                continue
            try:
                resp = await self.request(ctx, budget, "POST", urljoin(url, results["action"]), url,
                                          form_data(results, **{link_id: link_id}, **extra))
            except _PortalStop as exc:
                self.note(f"structured extract not fetched: {exc}")
                return
            body = resp.content
            if not body.lstrip().startswith(b"<?xml") and b"nachricht.reg" not in body[:4000]:
                err = portal_error(resp.text)
                self.note(f"{company.name}: structured extract (SI) not available - {err or 'the portal sent a page'}")
                continue
            try:
                si = parse_si(body)
            except ValueError as exc:
                self.note(f"{company.name}: structured extract unreadable ({exc})")
                continue
            yield self.F(Kind.ORGANIZATION, company.name, {k: v for k, v in {
                "legal_form": si["legal_form"], "founded": si["founded"], "purpose": si["purpose"],
                "capital": si["capital"], "euid_register_number": si["register_number"]}.items() if v})
            for o in si["officers"][:40]:
                for item in self.officer(company.name, o["name"], o["role"], "Handelsregister", kind=o["kind"]):
                    yield item
            if not si["officers"]:
                self.note(f"{company.name}: the structured extract names no officers ECHOINT could read")


# -- France -----------------------------------------------------------------------------------------

def _siren(vat: str) -> str:
    d = _digits(vat) if (vat or "").upper().startswith("FR") else ""
    return d[-9:] if len(d) >= 9 else ""


@register
class FranceRegistre(_RegisterModule):
    name = "fr-registre"
    description = ("French company register (Recherche d'entreprises, free, no key): SIREN, status, seat, activity "
                   "and officers (RNE)")
    jurisdiction = "fr"
    rate_limits = {"recherche-entreprises.api.gouv.fr": 0.2}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        for company in self.candidates(ctx):
            siren = _siren(company.vat)
            data = await ctx.http.get_json(FR_API, params={"q": siren or core_name(company.name), "per_page": 10})
            results = (data or {}).get("results") or []
            match = next((r for r in results if siren and r.get("siren") == siren), None) or next(
                (r for r in results if any(matches_company(n, company.name)
                                           for n in (r.get("nom_raison_sociale") or "", r.get("nom_complet") or ""))),
                None)
            if not match:
                self.note(f"{company.name}: not found in the French register")
                continue
            siren = match.get("siren", "")
            seat = match.get("siege") or {}
            # a sole trader's registered address is usually their home: city only
            sole = bool((match.get("complements") or {}).get("est_entrepreneur_individuel")) or \
                str(match.get("nature_juridique") or "") == "1000"
            place = {} if sole else {"address": seat.get("adresse"), "lat": seat.get("latitude"),
                                     "lon": seat.get("longitude")}
            for item in self.company(company, {
                    **place,
                    "register": f"SIREN {siren}", "registered_name": match.get("nom_complet"),
                    "company_status": "active" if match.get("etat_administratif") == "A" else "closed",
                    "incorporated": match.get("date_creation"), "dissolved": match.get("date_fermeture"),
                    "city": seat.get("libelle_commune"), "activity_code": match.get("activite_principale"),
                    "legal_form_code": match.get("nature_juridique"),
                    "url": f"https://annuaire-entreprises.data.gouv.fr/entreprise/{siren}",
                    "context": "French register (Recherche d'entreprises)"},
                    f"SIREN {siren}", "Recherche d'entreprises (SIREN)" if _siren(company.vat) else
                    "Recherche d'entreprises (exact name)", match.get("date_creation") or ""):
                yield item
            for d in (match.get("dirigeants") or [])[:40]:
                role = d.get("qualite") or "dirigeant"
                if d.get("type_dirigeant") == "personne physique":
                    name, kind = person_name(d.get("prenoms", ""), d.get("nom", "")), "person"
                else:
                    name, kind = d.get("denomination") or "", "organization"
                for item in self.officer(company.name, name, role, "French register (RNE)", kind=kind):
                    yield item


@register
class FranceRegistrePerson(Module):
    name = "fr-registre-person"
    description = "French company register (free, no key): companies the person directs, matched by name (RNE officers)"
    targets = (TargetType.PERSON,)
    category = "registers"
    rate_limits = {"recherche-entreprises.api.gouv.fr": 0.2}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last, _ = split_name(target)
        if not last:
            return
        data = await ctx.http.get_json(FR_API, params={"nom_personne": last, "prenoms_personne": first,
                                                       "type_personne": "dirigeant", "per_page": 25})
        hits = []
        for r in (data or {}).get("results") or []:
            for d in r.get("dirigeants") or []:
                if d.get("type_dirigeant") == "personne physique" and name_matches(
                        f"{d.get('prenoms', '')} {d.get('nom', '')}", first, last):
                    hits.append((r, d))
        if not hits:
            self.note("no French company lists an officer with this name")
            return
        # birth years tell namesakes apart; they are compared here, never stored
        years = {d.get("annee_de_naissance") for _, d in hits if d.get("annee_de_naissance")}
        if len(years) > 1:
            self.note(f"{len(years)} different people with this name are French officers (different birth years) "
                      f"- only companies matching a hint are attributed with confidence")
        if ((data or {}).get("total_results") or 0) > 25:
            self.note(f"{data['total_results']} French companies match the name; the first 25 were checked")
        hint = (ctx.options.person.company or "").strip()
        for r, d in hits[:25]:
            org = r.get("nom_complet") or ""
            if not org:
                continue
            siren = r.get("siren", "")
            hinted = bool(hint) and (matches_company(org, hint) or core_name(hint).lower() in org.lower())
            conf = "high" if hinted else ("medium" if len(years) <= 1 else "low")
            role = d.get("qualite") or "dirigeant"
            yield self.F(Kind.ORGANIZATION, org, {
                "jurisdiction": "fr", "register": f"SIREN {siren}", "context": "French register (RNE)",
                "company_status": "active" if r.get("etat_administratif") == "A" else "closed",
                "url": f"https://annuaire-entreprises.data.gouv.fr/entreprise/{siren}"})
            yield self.R(("person", target), "officer_of", ("organization", org), conf,
                         f"{role} (French register RNE{', company closed' if r.get('etat_administratif') == 'C' else ''})",
                         role=role, role_type="registered")


# -- Norway -----------------------------------------------------------------------------------------

@register
class Brreg(_RegisterModule):
    name = "brreg"
    description = ("Norwegian Brønnøysund registers (free, no key): organisation number, status, capital, website, "
                   "names over time and roles (CEO, board, auditor)")
    jurisdiction = "no"
    rate_limits = {"data.brreg.no": 0.2}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        for company in self.candidates(ctx):
            orgnr = _digits(company.vat)[:9] if company.vat.upper().startswith("NO") else ""
            if orgnr:
                unit = await ctx.http.get_json(f"{NO_API}/enheter/{orgnr}")
            else:
                data = await ctx.http.get_json(f"{NO_API}/enheter", params={"navn": core_name(company.name), "size": 20})
                units = ((data or {}).get("_embedded") or {}).get("enheter") or []
                unit = next((u for u in units if matches_company(u.get("navn", ""), company.name)), None)
            if not unit:
                self.note(f"{company.name}: not found in the Norwegian register")
                continue
            orgnr = unit.get("organisasjonsnummer", "")
            status = ("deleted" if unit.get("slettedato") else "bankrupt" if unit.get("konkurs") else
                      "in liquidation" if unit.get("underAvvikling") or
                      unit.get("underTvangsavviklingEllerTvangsopplosning") else "active")
            capital = unit.get("kapital") or {}
            office = unit.get("forretningsadresse") or {}
            street = ", ".join(x for x in [*(office.get("adresse") or []),
                                           f"{office.get('postnummer', '')} {office.get('poststed', '')}".strip()] if x)
            sole = (unit.get("organisasjonsform") or {}).get("kode") == "ENK"   # sole proprietorship: home address
            for item in self.company(company, {
                    "address": "" if sole else street,
                    "register": f"Enhetsregisteret {orgnr}", "registered_name": unit.get("navn"),
                    "legal_form": (unit.get("organisasjonsform") or {}).get("beskrivelse"), "company_status": status,
                    "incorporated": unit.get("stiftelsesdato"), "dissolved": unit.get("slettedato"),
                    "city": (unit.get("forretningsadresse") or {}).get("poststed"),
                    "employees": unit.get("antallAnsatte"),
                    "capital": f"{capital.get('belop')} {capital.get('valuta', '')}".strip() if capital.get("belop") else "",
                    "former_names": [{"name": n.get("navn"), "from": (n.get("fraDato") or "")[:10],
                                      "to": (n.get("tilDato") or "")[:10]} for n in unit.get("historiskeNavn") or []],
                    "url": f"https://virksomhet.brreg.no/nb/oppslag/enheter/{orgnr}",
                    "context": "Norwegian Brønnøysund registers"},
                    f"Enhetsregisteret {orgnr}", "Brønnøysund registers" + (" (VAT number)" if company.vat else
                                                                            " (exact name)"),
                    unit.get("registreringsdatoEnhetsregisteret") or ""):
                yield item
            if host := _host(unit.get("hjemmeside") or ""):
                yield self.R(("organization", company.name), "has_domain", ("domain", host), "high",
                             "website registered with the Brønnøysund registers")
            try:
                roles = await ctx.http.get_json(f"{NO_API}/enheter/{orgnr}/roller")
            except SourceError as exc:
                self.note(f"roles not read: {exc}")
                continue
            for group in (roles or {}).get("rollegrupper") or []:
                for r in (group.get("roller") or [])[:40]:
                    role = (r.get("type") or {}).get("beskrivelse") or (group.get("type") or {}).get("beskrivelse")
                    former = bool(r.get("avregistrert") or r.get("fratraadt"))
                    if person := r.get("person"):
                        n = person.get("navn") or {}
                        former = former or bool(person.get("erDoed"))
                        items = self.officer(company.name, person_name(n.get("fornavn", ""), n.get("etternavn", "")),
                                             role, "Brønnøysund registers", former=former)
                    elif unit_ := r.get("enhet"):
                        items = self.officer(company.name, " ".join(unit_.get("navn") or []), role,
                                             "Brønnøysund registers", kind="organization", former=former)
                    else:
                        continue
                    for item in items:
                        yield item


# -- Finland ----------------------------------------------------------------------------------------

def _fi_text(descriptions: list[dict] | None) -> str:
    """English text of a PRH description list, else the first one."""
    descriptions = descriptions or []
    return next((d.get("description", "") for d in descriptions if d.get("languageCode") == "3"),
                descriptions[0].get("description", "") if descriptions else "")


@register
class Prh(_RegisterModule):
    name = "prh"
    description = ("Finnish Trade Register / YTJ open data (free, no key): business ID, status, names over time, "
                   "website (officers are not in the open data)")
    jurisdiction = "fi"
    rate_limits = {"avoindata.prh.fi": 0.3}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        for company in self.candidates(ctx):
            d = _digits(company.vat) if company.vat.upper().startswith("FI") else ""
            params = {"businessId": f"{d[:7]}-{d[7]}"} if len(d) == 8 else {"name": core_name(company.name)}
            data = await ctx.http.get_json(FI_API, params=params)
            found = (data or {}).get("companies") or []
            match = next((c for c in found if "businessId" in params), None) or next(
                (c for c in found if any(matches_company(n.get("name", ""), company.name)
                                         for n in c.get("names") or [] if not n.get("endDate"))), None)
            if not match:
                self.note(f"{company.name}: not found in the Finnish register")
                continue
            bid = (match.get("businessId") or {}).get("value", "")
            names = match.get("names") or []
            current = next((n.get("name") for n in names if n.get("type") == "1" and not n.get("endDate")), "")
            situations = [_fi_text(s.get("descriptions")) for s in match.get("companySituations") or []]
            address = next((a for a in match.get("addresses") or [] if a.get("type") == 1), {})
            city = next((p.get("city") for p in address.get("postOffices") or [] if p.get("languageCode") == "1"), "")
            form = _fi_text(((match.get("companyForms") or [{}])[0]).get("descriptions")).lower()
            sole = "sole trader" in form or "toiminimi" in form or "elinkeinonharjoittaja" in form
            street = " ".join(x for x in (address.get("street"), address.get("buildingNumber")) if x)
            line = ", ".join(x for x in (street, f"{address.get('postCode', '')} {_title(city or '')}".strip()) if x)
            for item in self.company(company, {
                    "address": "" if sole or not street else line,
                    "register": f"Business ID {bid}", "registered_name": current,
                    "legal_form": _fi_text(((match.get("companyForms") or [{}])[0]).get("descriptions")),
                    "company_status": "ended" if match.get("endDate") else (", ".join(s for s in situations if s)
                                                                            or "registered"),
                    "incorporated": match.get("registrationDate"), "dissolved": match.get("endDate"),
                    "city": _title(city or ""),
                    "trade_names": [n.get("name") for n in names if n.get("type") == "3" and not n.get("endDate")][:10],
                    "former_names": [{"name": n.get("name"), "from": n.get("registrationDate", ""),
                                      "to": n.get("endDate", "")} for n in names
                                     if n.get("type") == "1" and n.get("endDate")],
                    "url": f"https://tietopalvelu.ytj.fi/yritys/{bid}",
                    "context": "Finnish Trade Register (YTJ open data)"},
                    f"Business ID {bid}", "PRH / YTJ open data", (match.get("businessId") or {}).get(
                        "registrationDate") or ""):
                yield item
            if host := _host((match.get("website") or {}).get("url") or ""):
                yield self.R(("organization", company.name), "has_domain", ("domain", host), "high",
                             "website registered with the Finnish Trade Register")
            self.note("Finnish open data lists no officers (PRH sells trade register extracts)")


# -- Czech Republic ---------------------------------------------------------------------------------

@register
class Ares(_RegisterModule):
    name = "ares"
    description = ("Czech ARES and public register (free, no key): IČO, status, file number, names over time, "
                   "statutory body and supervisory board with dates, company shareholders")
    jurisdiction = "cz"
    rate_limits = {"ares.gov.cz": 0.2}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        for company in self.candidates(ctx):
            ico = _digits(company.vat)[:8] if company.vat.upper().startswith("CZ") else ""
            if ico:
                subject = await ctx.http.get_json(f"{CZ_API}/ekonomicke-subjekty/{ico}")
            else:
                resp = await ctx.http.post(f"{CZ_API}/ekonomicke-subjekty/vyhledat",
                                           json={"obchodniJmeno": company.name, "pocet": 10})
                found = (resp.json() if resp.status_code == 200 else {}).get("ekonomickeSubjekty") or []
                subject = next((s for s in found if matches_company(s.get("obchodniJmeno", ""), company.name)), None)
            if not subject:
                self.note(f"{company.name}: not found in ARES")
                continue
            ico = subject.get("ico", "")
            seat = subject.get("sidlo") or {}
            try:   # sole traders and associations have no public-register record
                vr = await ctx.http.get_json(f"{CZ_API}/ekonomicke-subjekty-vr/{ico}", none_on=(400, 404))
            except SourceError as exc:
                self.note(f"{company.name}: public register record not read ({exc})")
                vr = None
            records = (vr or {}).get("zaznamy") or []
            rec = next((z for z in records if z.get("primarniZaznam")), records[0] if records else {})
            files = [s for s in rec.get("spisovaZnacka") or [] if not s.get("datumVymazu")]
            file_no = f"{files[0].get('oddil', '')} {files[0].get('vlozka', '')} ({files[0].get('soud', '')})" if files else ""
            sole = str(subject.get("pravniForma") or "").startswith("1")   # 1xx: natural persons in business
            for item in self.company(company, {
                    "address": "" if sole else seat.get("textovaAdresa"),
                    "register": f"IČO {ico}", "registered_name": subject.get("obchodniJmeno"), "vat": subject.get("dic"),
                    "file_number": file_no.strip(), "incorporated": subject.get("datumVzniku"),
                    "dissolved": subject.get("datumZaniku"), "city": seat.get("nazevObce"),
                    "company_status": {"AKTIVNI": "active", "ZANIKLY": "dissolved"}.get(
                        rec.get("stavSubjektu") or "", (rec.get("stavSubjektu") or "").lower()) or
                    ("dissolved" if subject.get("datumZaniku") else "active"),
                    "former_names": [{"name": n.get("hodnota"), "from": n.get("datumZapisu", ""),
                                      "to": n.get("datumVymazu", "")} for n in rec.get("obchodniJmeno") or []
                                     if n.get("datumVymazu")],
                    "url": f"https://ares.gov.cz/ekonomicke-subjekty?ico={ico}", "context": "Czech ARES / public register"},
                    f"IČO {ico}", "ARES" + (" (VAT number)" if company.vat else " (exact name)"),
                    subject.get("datumVzniku") or ""):
                yield item
            members = []
            for body in (rec.get("statutarniOrgany") or []) + (rec.get("ostatniOrgany") or []):
                for m in body.get("clenoveOrganu") or []:
                    span = (m.get("clenstvi") or {}).get("clenstvi") or {}
                    role = ((m.get("clenstvi") or {}).get("funkce") or {}).get("nazev") or m.get("nazevAngazma") \
                        or body.get("nazevOrganu")
                    members.append((m, role, span.get("vznikClenstvi") or m.get("datumZapisu", ""),
                                    span.get("zanikClenstvi") or m.get("datumVymazu", "")))
            current = [x for x in members if not x[3]]
            former = sorted((x for x in members if x[3]), key=lambda x: x[3], reverse=True)[:30]
            for m, role, start, end in current + former:
                if fo := m.get("fyzickaOsoba"):
                    items = self.officer(company.name, person_name(fo.get("jmeno", ""), fo.get("prijmeni", "")), role,
                                         "Czech public register", start=start, end=end)
                elif po := m.get("pravnickaOsoba"):
                    items = self.officer(company.name, po.get("obchodniJmeno") or "", role,
                                         "Czech public register", kind="organization", start=start, end=end)
                else:
                    continue
                for item in items:
                    yield item
            for holding in rec.get("akcionari") or []:
                for m in holding.get("clenoveOrganu") or []:
                    holder = " ".join(((m.get("pravnickaOsoba") or {}).get("obchodniJmeno") or "").split())
                    if holder and not m.get("datumVymazu"):
                        yield self.F(Kind.ORGANIZATION, holder, {"context": f"shareholder of {company.name}"})
                        yield self.R(("organization", holder), "shareholder_of", ("organization", company.name), "high",
                                     "registered shareholder (Czech public register)",
                                     valid_from=m.get("datumZapisu", ""))


# -- Switzerland ------------------------------------------------------------------------------------

# SOGC notices list people under these headings (German, French, Italian), each entry ending with ';'
_SOGC_JOINED = re.compile(r"(?:Eingetragene Personen(?: neu oder mutierend)?|Neu eingetragene Personen|"
                          r"Personne\(s\) inscrite\(s\)|Inscription ou modification de personne\(s\)|"
                          r"Nuove persone iscritte(?: o modifiche)?|Persone iscritte)\s*:", re.I)
_SOGC_LEFT = re.compile(r"(?:Ausgeschiedene Personen(?: und erloschene Unterschriften)?|"
                        r"Personne\(s\) et signature\(s\) radiée\(s\)|Persone dimissionarie e firme cancellate)\s*:", re.I)
_SOGC_ROLE = re.compile(r"\b(?:Mitglied\w*|Präsident\w*|Vizepräsident\w*|Geschäftsführer\w*|Gesellschafter\w*|Direktor\w*|"
                        r"Prokur\w*|Revisionsstelle|Liquidator\w*|Inhaber\w*|Delegierte\w*|Vorsitzende\w*|"
                        r"membre|présidente?|vice-présidente?|gérante?|directeur|directrice|associée?|organe de révision|"
                        r"fondé de procuration|liquidat\w*|titulaire|membro|presidente|vicepresidente|gerente|"
                        r"direttore|socio|ufficio di revisione|procuratore)\b[^,;]*", re.I)
_ORG_HINT = re.compile(r"\(CHE-?\d|\b(?:AG|SA|GmbH|Sàrl|Sagl|Ltd|S\.A\.|Genossenschaft)\b")


def sogc_people(message: str) -> list[tuple[str, str, str, str]]:
    """(name, role, 'joined'|'left', 'person'|'organization') from an SOGC register notice."""
    text = " ".join(re.sub(r"<[^>]+>", " ", message or "").split())
    marks = sorted([(m.start(), m.end(), "joined") for m in _SOGC_JOINED.finditer(text)] +
                   [(m.start(), m.end(), "left") for m in _SOGC_LEFT.finditer(text)])
    out: list[tuple[str, str, str, str]] = []
    for i, (_, end, change) in enumerate(marks):
        section = text[end:marks[i + 1][0] if i + 1 < len(marks) else len(text)]
        section = re.split(r"\.\s+(?=[A-ZÄÖÜ][a-zäöü]+\s[a-zäöü]+\s?:)", section)[0]   # stop at the next heading
        for entry in section.split(";"):
            parts = [p.strip(" .") for p in entry.split(",") if p.strip(" .")]
            if not parts:
                continue
            role_m = _SOGC_ROLE.search(entry)
            role = role_m.group(0).strip(" .") if role_m else ""
            if _ORG_HINT.search(parts[0]):
                out.append((re.sub(r"\s*\(CHE[^)]*\)", "", parts[0]).strip(), role, change, "organization"))
            elif len(parts) >= 2 and re.fullmatch(r"[^\W\d_][\w'\- ]*", parts[0]) and re.fullmatch(
                    r"[^\W\d_][\w'\- ]*", parts[1]):
                out.append((person_name(parts[1], parts[0]), role, change, "person"))
    return out


@register
class Zefix(_RegisterModule):
    name = "zefix"
    description = ("Swiss commercial register (Zefix; free credentials from zefix@bj.admin.ch, key 'zefix' = "
                   "'user:password'): UID, status, purpose, capital, auditors, people from SOGC notices with dates")
    jurisdiction = "ch"
    requires_key = "zefix"
    rate_limits = {"www.zefix.admin.ch": 0.5}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        auth = base64.b64encode((ctx.config.key("zefix") or "").encode()).decode()
        headers = {"Authorization": f"Basic {auth}", "Accept": "application/json"}
        for company in self.candidates(ctx):
            uid = "CHE" + _digits(company.vat)[:9] if company.vat.upper().startswith("CHE") else ""
            if not uid:
                resp = await ctx.http.post(f"{ZEFIX}/company/search", json={"name": company.name, "activeOnly": False},
                                           headers=headers)
                if resp.status_code in (401, 403):
                    self.note("Zefix refused the credentials (key 'zefix' must be 'user:password')")
                    return
                found = resp.json() if resp.status_code == 200 else []
                short = next((c for c in found or [] if matches_company(c.get("name", ""), company.name)), None)
                uid = (short or {}).get("uid", "")
            if not uid:
                self.note(f"{company.name}: not found in Zefix")
                continue
            full = await ctx.http.get_json(f"{ZEFIX}/company/uid/{quote(uid)}", headers=headers)
            rec = (full[0] if isinstance(full, list) and full else full) or {}
            if not rec:
                continue
            pretty = f"CHE-{uid[3:6]}.{uid[6:9]}.{uid[9:12]}" if len(uid) == 12 else uid
            form = ((rec.get("legalForm") or {}).get("name") or {})
            addr = rec.get("address") or {}
            street = " ".join(x for x in (addr.get("street"), addr.get("houseNumber")) if x)
            sole = "einzel" in str(form.get("de") or "").lower()   # sole proprietorship: home address
            for item in self.company(company, {
                    "address": "" if sole or not street else
                    f"{street}, {addr.get('swissZipCode', '')} {addr.get('city', '')}".strip(" ,"),
                    "register": f"UID {pretty}", "registered_name": rec.get("name"),
                    "legal_form": form.get("en") or form.get("de"), "seat": rec.get("legalSeat"),
                    "company_status": (rec.get("status") or "").lower().replace("_", " "),
                    "dissolved": rec.get("deletionDate"), "purpose": (rec.get("purpose") or "")[:600],
                    "capital": f"{rec.get('capitalNominal')} {rec.get('capitalCurrency') or ''}".strip()
                    if rec.get("capitalNominal") else "", "city": (rec.get("address") or {}).get("city"),
                    "former_names": [{"name": n.get("name")} for n in rec.get("oldNames") or [] if n.get("name")],
                    "url": rec.get("cantonalExcerptWeb") or "", "context": "Swiss commercial register (Zefix)"},
                    f"UID {pretty}", "Zefix" + (" (UID from the VAT number)" if company.vat else " (exact name)")):
                yield item
            for audit in rec.get("auditCompanies") or []:
                for item in self.officer(company.name, audit.get("name", ""), "auditor", "Zefix", kind="organization"):
                    yield item
            for other in rec.get("wasTakenOverBy") or []:
                if other.get("name"):
                    yield self.R(("organization", company.name), "taken_over_by", ("organization", other["name"]),
                                 "high", "Zefix")
            # people: dated SOGC notices, oldest first, so a later departure closes an earlier entry
            people: dict[str, dict] = {}
            for pub in sorted(rec.get("sogcPub") or [], key=lambda p: p.get("sogcDate") or ""):
                for name, role, change, kind in sogc_people(pub.get("message", "")):
                    p = people.setdefault(name, {"role": role, "kind": kind, "start": "", "end": ""})
                    if change == "joined":
                        p["start"] = p["start"] or pub.get("sogcDate", "")
                        p["end"], p["role"] = "", role or p["role"]
                    else:
                        p["end"] = pub.get("sogcDate", "")
            for name, p in list(people.items())[:60]:
                for item in self.officer(company.name, name, p["role"], "Zefix / SOGC", kind=p["kind"],
                                         start=p["start"], end=p["end"]):
                    yield item


# -- OpenCorporates ---------------------------------------------------------------------------------

_OC_JURISDICTIONS = {"gb", "de", "fr", "nl", "no", "fi", "cz", "ch", "at", "be", "dk", "se", "ie", "lu", "sk", "pl",
                     "es", "it"}


# corporate officers (secretaries, nominees, auditors), whatever the capitalisation
_CORPORATE = re.compile(r"\b(?:ltd|limited|plc|llp|llc|inc|corp|corporation|gmbh|ag|s\.?a\.?s?|sarl|b\.?v\.?|"
                        r"n\.?v\.?|asa?|oyj?|ab|se|kg|company|holdings?|services|secretaries|nominees|trustees?)\.?$", re.I)


def _oc_person(raw: str) -> str:
    """'DOE, Jane Mary' and 'Jane DOE' -> 'Jane Doe'."""
    raw = " ".join((raw or "").split())
    if "," in raw:
        last, _, first = raw.partition(",")
        return person_name(first, last)
    return " ".join(_title(w) if w.isupper() else w for w in raw.split())


@register
class OpenCorporatesCompany(_RegisterModule):
    name = "opencorporates"
    description = ("OpenCorporates (key; free tier 50 requests a day): company record and dated officers from "
                   "140+ registers")
    requires_key = "opencorporates"
    rate_limits = {"api.opencorporates.com": 1.0}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        from echoint.modules.registers import form_jurisdictions

        token = ctx.config.key("opencorporates")
        wanted = companies(ctx)[:2]   # each lookup costs two of the 50 daily requests
        if not wanted:
            self.note("no legal entity known - run org-profile or pass --org")
            return
        for company in wanted:
            where = jurisdictions_of(ctx, company) & _OC_JURISDICTIONS
            params = {"q": core_name(company.name), "api_token": token, "per_page": 10}
            if len(where) == 1:
                params["jurisdiction_code"] = next(iter(where))
            try:
                data = await ctx.http.get_json(f"{OC}/companies/search", params=params)
            except SourceError as exc:
                self.note(f"OpenCorporates: {exc} (quota: 50 requests a day, 200 a month on the free tier)")
                return
            found = [c.get("company") or {} for c in (((data or {}).get("results") or {}).get("companies") or [])]
            match = next((c for c in found if matches_company(c.get("name", ""), company.name)), None)
            if not match:
                self.note(f"{company.name}: no OpenCorporates record with this name")
                continue
            jur, number = match.get("jurisdiction_code", ""), match.get("company_number", "")
            for item in self.company(company, {
                    "jurisdiction": jur, "register": f"{jur.upper()} {number}", "registered_name": match.get("name"),
                    "company_status": match.get("current_status"), "company_type": match.get("company_type"),
                    "incorporated": match.get("incorporation_date"), "dissolved": match.get("dissolution_date"),
                    "address": match.get("registered_address_in_full"),
                    "former_names": [{"name": n.get("company_name"), "to": n.get("con_date") or n.get("end_date", "")}
                                     for n in match.get("previous_names") or [] if n.get("company_name")],
                    "url": match.get("opencorporates_url"), "context": "OpenCorporates"},
                    f"{jur.upper()} {number}", "OpenCorporates company search (exact name)",
                    match.get("incorporation_date") or ""):
                yield item
            try:
                detail = await ctx.http.get_json(f"{OC}/companies/{quote(jur)}/{quote(number)}",
                                                 params={"api_token": token})
            except SourceError as exc:
                self.note(f"OpenCorporates officers not read: {exc}")
                continue
            officers = [o.get("officer") or {} for o in
                        ((((detail or {}).get("results") or {}).get("company") or {}).get("officers") or [])]
            for o in officers[:60]:
                raw = o.get("name") or ""
                kind = "organization" if form_jurisdictions(raw) or _CORPORATE.search(raw.strip()) else "person"
                name = raw if kind == "organization" else _oc_person(raw)
                for item in self.officer(company.name, name, o.get("position") or "officer", "OpenCorporates",
                                         kind=kind, start=o.get("start_date") or "", end=o.get("end_date") or "",
                                         former=bool(o.get("inactive"))):
                    yield item
