"""Colleagues: everyone who works or worked at the person's employer (or at the company target).

Once a scan knows where someone works - a team page, a register entry, --company/--domain - this module runs
the company-side sources against the employer's website:

- org-profile: the legal entity and the officers its imprint names
- the company registers of its country: registered officers (Handelsregister, France, Norway, ...)
- employees: team pages, archived team pages (former staff), LinkedIn/XING titles, GitHub org members

If the person leads the company (CEO, Geschäftsführer, Vorstand, founder, owner ...), the staff found are
the people working under them. Everything comes from public sources; colleagues are listed with their
role, current/former status and evidence, nothing about them is looked up beyond that.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import replace
from typing import AsyncIterator

from echoint.core.models import Finding, Kind, Relation, ResultSet, TargetType, node_id
from echoint.core.names import name_matches, split_name
from echoint.modules.base import Context, Module, PersonHints, register

LEADER_RE = re.compile(
    r"\b(?:CEO|Chief Executive|Managing Director|Geschäftsführer\w*|Geschäftsführung|Vorstand(?:svorsitzende\w*)?|"
    r"Vorsitzende\w* des Vorstands|Inhaber\w*|Owner|Founder|Co-Founder|Gründer\w*|Mitgründer\w*|President|"
    r"Präsident\w*|Directeur Général|Président\w*|Gérant\w*|Daglig leder|Toimitusjohtaja|Jednatel\w*|"
    r"Předseda představenstva|Managing Partner|Geschäftsleit\w*|Executive Director)\b", re.I)
_SHARED = ("linkedin.com", "xing.com", "facebook.com", "instagram.com", "twitter.com", "x.com", "github.com",
           "youtube.com", "google.com", "medium.com", "wordpress.com", "wix.com", "jimdo.com")


def employer_domains(ctx: Context, target: str) -> list[tuple[str, str, str]]:
    """(domain, organisation, why) of the employers whose staff to list, most certain first."""
    from echoint.modules.email import FREE_PROVIDERS

    out: dict[str, tuple[str, str, str]] = {}

    def add(domain: str, org: str, why: str) -> None:
        domain = (domain or "").lower().removeprefix("www.").strip(".")
        if domain and "." in domain and domain not in FREE_PROVIDERS and not domain.endswith(_SHARED):
            out.setdefault(domain, (domain, org, why))

    rels = ctx.results.relations
    if ctx.target_type is TargetType.ORGANIZATION:
        root = node_id("organization", target)
        for r in rels:
            if r.src == root and r.rel == "has_domain" and r.confidence in ("high", "confirmed"):
                add(r.dst.split(":", 1)[1], target, "website named in the company register")
        return list(out.values())[:2]
    hints = ctx.options.person
    if hints.domain:
        add(hints.domain, hints.company, "the employer domain given (--domain / --company)")
    person = node_id("person", target)
    employers = {r.dst.split(":", 1)[1]: r for r in rels if r.src == person and r.dst.startswith("organization:")
                 and r.rel in ("works_at", "officer_of") and r.confidence in ("medium", "high", "confirmed")}
    for f in ctx.results.of_kind(Kind.ORGANIZATION):
        if f.value in employers and f.data.get("domain"):
            add(f.data["domain"], f.value, f"works at {f.value} ({employers[f.value].evidence[0][:80] if employers[f.value].evidence else 'found'})")
    for r in rels:
        org = r.src.split(":", 1)[1] if r.src.startswith("organization:") else ""
        if org in employers and r.rel == "has_domain":
            add(r.dst.split(":", 1)[1], org, f"works at {org}")
    return list(out.values())[:2]


def leader_role(ctx: Context, target: str, extra: list) -> str:
    """The person's leading role ('CEO', 'Geschäftsführer') from what the scans found, else ''."""
    first, last, _ = split_name(target)

    def is_target(node: str) -> bool:
        return node.startswith("person:") and name_matches(node.split(":", 1)[1], first, last)

    roles = [str(r.data.get("role") or "") + " " + " ".join(r.evidence) for r in [*ctx.results.relations, *extra]
             if isinstance(r, Relation) and is_target(r.src) and r.rel in ("works_at", "officer_of")]
    roles += [str(f.data.get("role") or "") for f in extra if isinstance(f, Finding) and f.kind == "person"
              and name_matches(f.value, first, last)]
    for text in roles:
        if m := LEADER_RE.search(text):
            return m.group(0)
    return ""


@register
class Colleagues(Module):
    name = "colleagues"
    description = ("Colleagues and staff of the person's employer (or the company target): imprint officers, "
                   "registered officers, team pages, archived team pages, LinkedIn/XING titles, GitHub org members")
    targets = (TargetType.PERSON, TargetType.ORGANIZATION)
    category = "people"
    stage = 3        # after person-pages (where they work) and the registers (the company's website)
    timeout = 900

    def submodules(self, ctx: Context) -> list:
        from echoint.modules.employees import Employees
        from echoint.modules.orgprofile import OrgProfile
        from echoint.modules.registers import CompaniesHouseCompany
        from echoint.modules.registers_intl import (
            Ares,
            Brreg,
            FranceRegistre,
            Handelsregister,
            OpenCorporatesCompany,
            Zefix,
        )

        # a company target already ran its registers; a person's employer needs them here
        registers = [] if ctx.target_type is TargetType.ORGANIZATION else [
            Handelsregister, FranceRegistre, Brreg, Ares, Zefix, OpenCorporatesCompany, CompaniesHouseCompany]
        return [OrgProfile, *registers, Employees]

    async def collect(self, mod, domain: str, sub: Context) -> list:
        items: list = []

        async def consume() -> None:
            async for item in mod.run(domain, sub):
                items.append(item)
                if isinstance(item, Relation):
                    sub.results.add_relation(item)
                else:
                    sub.results.add(item)

        for host, interval in mod.rate_limits.items():
            sub.http.set_rate(host, interval)
        try:
            await asyncio.wait_for(consume(), timeout=mod.timeout or 300)
        except asyncio.TimeoutError:
            self.note(f"{mod.name} timed out for {domain} (partial results kept)")
        except Exception as exc:   # one failing source must not lose the others
            self.note(f"{mod.name} failed for {domain}: {exc}")
        for n in mod.notes:
            self.note(f"{mod.name} ({domain}): {n}")
        return items

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        employers = employer_domains(ctx, target)
        if not employers:
            self.note("employer unknown - pass --company/--domain, or let person-pages find the team page"
                      if ctx.target_type is TargetType.PERSON else "no website known for the company")
            return
        is_person = ctx.target_type is TargetType.PERSON
        first, last, _ = split_name(target) if is_person else ("", "", [])
        for domain, org, why in employers:
            self.note(f"{domain}: {why}")
            sub = replace(ctx, results=ResultSet(), main_target=domain, target_type=TargetType.DOMAIN,
                          options=replace(ctx.options, org_name=ctx.options.org_name or org, person=PersonHints(),
                                          sources=None, exclude=[]))
            emitted: list = []
            for cls in self.submodules(ctx):
                mod = cls()
                ok, _ = mod.available(sub)
                if not ok or not mod.enabled_by_options(sub.options):
                    continue
                if cls.__name__ == "Employees":
                    # staff are linked to the legal entity the imprint names, like the registered officers
                    legal = next((f.data.get("legal_name") for f in sub.results.of_kind(Kind.ORGANIZATION)
                                  if f.data.get("legal_name")), "")
                    if legal:
                        sub.options = replace(sub.options, org_name=legal)
                emitted += await self.collect(mod, domain, sub)
            staff = {f.value for f in emitted if isinstance(f, Finding) and f.kind == "person" and f.data.get("status")}
            for item in emitted:
                if is_person and isinstance(item, Finding) and item.kind == "person" and item.data.get("status") \
                        and not name_matches(item.value, first, last):
                    item.data["colleague_of"] = target
                yield item
            employer = next((f.data.get("legal_name") for f in emitted if isinstance(f, Finding)
                             and f.kind == "organization" and f.data.get("legal_name")), "") or org or domain
            current = sum(1 for f in emitted if isinstance(f, Finding) and f.kind == "person"
                          and f.data.get("status") == "current" and not (is_person and name_matches(f.value, first, last)))
            yield self.F(Kind.INFO, f"Staff of {employer}: {len(staff)} people found ({current} current)",
                         {"staff_domains": [domain], "organization": employer, "staff": len(staff), "current": current})
            if is_person and (role := leader_role(ctx, target, emitted)):
                yield self.R(("person", target), "leads", ("organization", employer), "high",
                             f"{role} of {employer} ({current} current staff and officers found)", role=role)
                self.note(f"{target} leads {employer} ({role}): {current} current staff and officers listed")
