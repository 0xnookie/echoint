"""Company profile of a domain: who legally operates it, under which register entry, since when.

- follows redirects (brand moves: old.example -> new.example) and records them as domain aliases
- reads the imprint / legal notice: legal entity, register court + number, VAT ID, registered officers,
  "part of" statements and related companies linked on the site
- compares archived imprints (Wayback Machine, one per year) to date the operator and find earlier
  operators of the same domain (e.g. a predecessor company with another register number)

Officers named in an imprint are *registered* roles (legally required statements), as opposed to roles a
team page describes. Nothing is inferred beyond what the pages state.
"""

from __future__ import annotations

import time
from typing import AsyncIterator
from urllib.parse import urljoin, urlsplit

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType
from echoint.core.orgs import IMPRINT_PATH, Imprint, parse_imprint, related_sites
from echoint.core.pages import provenance
from echoint.modules.base import Context, Module, register

CDX = "https://web.archive.org/cdx/search/cdx"
_GUESSES = ("impressum", "imprint", "legal-notice", "legal", "colofon", "impressum/")


def _ym(ts: str) -> str:
    return f"{ts[:4]}-{ts[4:6]}"


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().removeprefix("www.")


@register
class OrgProfile(Module):
    name = "org-profile"
    description = ("Company behind the domain: legal entity, register entry, VAT ID, registered officers, group links, "
                   "redirects, and earlier operators from archived imprints")
    targets = (TargetType.DOMAIN,)
    category = "organization"
    timeout = 240
    rate_limits = {"web.archive.org": 1.0}

    async def fetch(self, ctx: Context, url: str) -> tuple[int, str, str]:
        try:
            resp = await ctx.http.get(url, headers={"User-Agent": BROWSER_UA, "Accept-Language": "de,en;q=0.8"},
                                      timeout=20, retries=1)
        except SourceError:
            return 0, "", url
        ok = resp.status_code == 200 and "html" in resp.headers.get("content-type", "html")
        return resp.status_code, (resp.text[:2_000_000] if ok else ""), str(resp.url)

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        today = time.strftime("%Y-%m")
        hosts = {domain}
        current: Imprint | None = None
        imprint_url = ""
        page = ""

        # 1) live site: redirects and today's imprint (skipped with --passive)
        if not ctx.options.passive:
            status, home, final = await self.fetch(ctx, f"https://{domain}/")
            if not home:
                status, home, final = await self.fetch(ctx, f"https://www.{domain}/")
            final_host = _host(final)
            if home and final_host and final_host != domain and not final_host.endswith("." + domain):
                hosts.add(final_host)
                yield self.F(Kind.INFO, f"{domain} redirects to {final_host}",
                             {"from": domain, "to": final_host, "context": "brand or domain move"})
                yield self.R(("domain", domain), "redirects_to", ("domain", final_host), "high",
                             f"https://{domain}/ -> {final}", as_of=today)
            if home:
                links = [urljoin(final, h) for h in _links(home) if IMPRINT_PATH.search(urlsplit(urljoin(final, h)).path)]
                links += [urljoin(final, g) for g in _GUESSES]
                for link in dict.fromkeys(links):
                    if _host(link) not in hosts:
                        continue
                    _, page, imprint_url = await self.fetch(ctx, link)
                    if page and (imp := parse_imprint(page, imprint_url)).any():
                        current = imp
                        break
                    page = ""

        # 2) archived imprints: who operated the domain when
        # grouped by legal name; register numbers are dated per entity (they can change or be mistyped)
        history: dict[str, dict] = {}
        latest_archived: tuple[str, Imprint, str] | None = None
        cdx_failures = 0
        for h in sorted(hosts):
            for path in ("impressum", "imprint", "legal-notice", "colofon"):
                try:
                    rows = (await ctx.http.get_json(CDX, params={
                        "url": f"{h}/{path}*", "output": "json", "fl": "timestamp,original",
                        "filter": "statuscode:200", "collapse": "timestamp:4"}, timeout=40, retries=2) or [])[1:]
                except SourceError:
                    cdx_failures += 1
                    continue
                for ts, original in rows[-10:]:
                    _, snap, _ = await self.fetch(ctx, f"https://web.archive.org/web/{ts}id_/{original}")
                    imp = parse_imprint(snap, original) if snap else None
                    if not imp or not (imp.legal_name or imp.register):
                        continue
                    ym, url = _ym(ts), f"https://web.archive.org/web/{ts}/{original}"
                    e = history.setdefault(imp.legal_name or imp.register, {
                        "imprint": imp, "first": ym, "last": ym, "hosts": set(), "url": url, "registers": {}})
                    e["first"], e["last"] = min(e["first"], ym), max(e["last"], ym)
                    e["hosts"].add(h)
                    if imp.register:
                        span = e["registers"].setdefault(imp.register, [ym, ym, url])
                        span[0], span[1] = min(span[0], ym), max(span[1], ym)
                    if latest_archived is None or ts > latest_archived[0]:
                        latest_archived = (ts, imp, url)
                if rows:
                    break   # one imprint path per host is enough
        if history:
            self.note(f"compared archived imprints: {len(history)} distinct operator(s)")
        elif cdx_failures:
            self.note(f"Wayback Machine lookups failed {cdx_failures}x - archived imprints not compared, try again later")
        for name, e in history.items():
            if len(e["registers"]) > 1:
                spans = "; ".join(f"{r} ({a} - {b})" for r, (a, b, _) in sorted(e["registers"].items(), key=lambda kv: kv[1][0]))
                self.note(f"{name}: the imprint stated different register numbers over time: {spans}")

        if current is None and latest_archived:
            ts, current, imprint_url = latest_archived
            self.note(f"live imprint not read; using the latest archived imprint ({_ym(ts)})")
        if current is None:
            self.note("no imprint / legal notice found (live or archived)")
            return

        # 3) the operator today (or at the latest archived imprint)
        org = current.legal_name or domain
        cur_hist = history.get(current.legal_name or current.register, {})
        since = cur_hist.get("first", "")
        yield self.F(Kind.ORGANIZATION, org, {
            "legal_name": current.legal_name, "register": current.register, "register_court": current.register_court,
            "register_number": current.register_number, "jurisdiction": current.jurisdiction, "vat": current.vat,
            "imprint": imprint_url, "status": "current", "first_seen": since, "last_seen": today,
            "provenance": provenance(imprint_url, page) if page else {"url": imprint_url},
            "context": f"operator of {', '.join(sorted(hosts))} per its imprint"})
        for h in sorted(hosts):
            yield self.R(("organization", org), "operates", ("domain", h), "high", f"imprint {imprint_url}",
                         valid_from=since, status="current")
        if current.register:
            span = cur_hist.get("registers", {}).get(current.register)
            yield self.R(("organization", org), "registered_as", ("registration", current.register), "high",
                         f"stated in the imprint {imprint_url}", vat=current.vat,
                         valid_from=span[0] if span else "")
        for reg, (a, b, url) in cur_hist.get("registers", {}).items():
            if reg != current.register:   # an earlier (or mistyped) register number of the same company
                yield self.R(("organization", org), "registered_as", ("registration", reg), "medium",
                             f"stated in archived imprints {a} - {b}: {url}", valid_from=a, valid_to=b)
        for name, role in current.officers:
            yield self.F(Kind.PERSON, name, {"role": role, "role_type": "registered", "organization": org,
                                             "status": "current", "status_basis": f"named in the imprint as {role}",
                                             "first_seen": today, "last_seen": today, "confidence": "high",
                                             "context": "current staff · imprint", "evidence_urls": [imprint_url]})
            yield self.R(("person", name), "officer_of", ("organization", org), "high",
                         f"named in the imprint as {role}", role=role, role_type="registered", as_of=today)
        for parent in current.part_of:
            yield self.F(Kind.ORGANIZATION, parent, {"context": f"parent / group company named in {org}'s imprint"})
            yield self.R(("organization", org), "part_of", ("organization", parent), "high", f"imprint {imprint_url}")
        if page:
            for name, host in related_sites(page, hosts):
                if name == org:
                    continue
                yield self.F(Kind.ORGANIZATION, name, {"domain": host, "context": f"linked from {domain}'s website"})
                yield self.R(("organization", org), "affiliated_with", ("organization", name), "medium",
                             f"linked as a related company on {imprint_url}")
                yield self.R(("organization", name), "has_domain", ("domain", host), "medium", f"link on {imprint_url}")

        # 4) earlier operators of the same domain(s)
        for name, e in sorted(history.items(), key=lambda kv: kv[1]["first"]):
            if name in (current.legal_name, current.register) or not e["imprint"].legal_name:
                continue
            regs = sorted(e["registers"].items(), key=lambda kv: kv[1][1])
            yield self.F(Kind.ORGANIZATION, name, {
                "legal_name": name, "register": regs[-1][0] if regs else "", "status": "former",
                "first_seen": e["first"], "last_seen": e["last"], "imprint": e["url"],
                "jurisdiction": e["imprint"].jurisdiction,
                "context": f"earlier operator of {', '.join(sorted(e['hosts']))} (archived imprints)"})
            for h in sorted(e["hosts"]):
                yield self.R(("organization", name), "operated", ("domain", h), "high",
                             f"archived imprints {e['first']} - {e['last']}", valid_from=e["first"],
                             valid_to=e["last"], status="former")
            for reg, (a, b, url) in regs:
                yield self.R(("organization", name), "registered_as", ("registration", reg), "high",
                             f"stated in archived imprints {a} - {b}: {url}", valid_from=a, valid_to=b)
            yield self.R(("organization", name), "preceded", ("organization", org), "medium",
                         f"operated {', '.join(sorted(e['hosts']))} until {e['last']}; {org} operates it now")


def _links(page: str) -> list[str]:
    import re

    return re.findall(r"<a\b[^>]*href=[\"']([^\"'#]+)[\"']", page, re.I)
