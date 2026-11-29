"""Breach, paste and infostealer exposure: Have I Been Pwned, XposedOrNot, LeakCheck, Hudson Rock."""

from __future__ import annotations

import asyncio
from typing import Any, AsyncIterator
from urllib.parse import quote

from echoint.core.extract import clean_host, is_subdomain, strip_tags
from echoint.core.http import AuthError, SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register

HIBP = "https://haveibeenpwned.com/api/v3"
SENSITIVE_CLASSES = {"passwords", "password hints", "credit cards", "bank account numbers", "auth tokens",
                     "security questions and answers", "social security numbers", "government issued ids",
                     "passport numbers", "partial credit card data", "historical passwords"}


def breach_severity(data_classes: list[str]) -> str:
    lowered = {c.lower() for c in data_classes}
    if lowered & SENSITIVE_CLASSES:
        return "high"
    return "medium"


def hibp_breach_data(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": b.get("Title") or b.get("Name"),
        "domain": b.get("Domain") or "",
        "breach_date": b.get("BreachDate"),
        "added": (b.get("AddedDate") or "")[:10],
        "accounts": b.get("PwnCount"),
        "data_classes": b.get("DataClasses", []),
        "verified": b.get("IsVerified"),
        "sensitive": b.get("IsSensitive"),
        "description": strip_tags(b.get("Description", ""))[:600],
    }


class _HibpBase(Module):
    optional_key = "hibp"

    def headers(self, ctx: Context) -> dict[str, str]:
        h = {"Accept": "application/json"}
        if key := ctx.config.key("hibp"):
            h["hibp-api-key"] = key
        return h

    async def configure_rate(self, ctx: Context) -> dict[str, Any]:
        """Read the subscription's requests-per-minute once and pace requests accordingly."""
        cache = ctx.cache.get("hibp_subscription")
        if cache is not None:
            return cache
        info: dict[str, Any] = {}
        if ctx.config.key("hibp"):
            try:
                info = await ctx.http.get_json(f"{HIBP}/subscription/status", headers=self.headers(ctx)) or {}
            except AuthError as exc:
                raise AuthError(f"hibp: API key rejected ({exc})") from exc
            rpm = info.get("Rpm") or 10
            ctx.http.force_rate("haveibeenpwned.com", 60.0 / rpm + 0.1)
        ctx.cache["hibp_subscription"] = info
        return info


@register
class HibpEmail(_HibpBase):
    name = "hibp"
    description = "Have I Been Pwned: breaches, pastes (and stealer logs on Pwned 5+) for an email"
    targets = (TargetType.EMAIL,)
    category = "breaches"
    requires_key = "hibp"
    optional_key = None
    timeout = 300

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        sub = await self.configure_rate(ctx)
        acct = quote(email)
        breaches = await ctx.http.get_json(
            f"{HIBP}/breachedaccount/{acct}", params={"truncateResponse": "false", "includeUnverified": "true"},
            headers=self.headers(ctx), retries=4,
        )
        for b in breaches or []:
            data = hibp_breach_data(b)
            yield self.F(Kind.BREACH, b.get("Name") or data["title"], data, severity=breach_severity(data["data_classes"]))
        pastes = await ctx.http.get_json(f"{HIBP}/pasteaccount/{acct}", headers=self.headers(ctx), retries=4)
        for p in pastes or []:
            pid = f"{p.get('Source')}/{p.get('Id')}"
            yield self.F(Kind.PASTE, pid, {
                "title": p.get("Title") or "", "date": (p.get("Date") or "")[:10],
                "emails_in_paste": p.get("EmailCount"), "source": p.get("Source"),
            }, severity="medium")
        if sub.get("IncludesStealerLogs"):
            domains = await ctx.http.get_json(f"{HIBP}/stealerlogsbyemail/{acct}", headers=self.headers(ctx),
                                              none_on=(404, 403))
            if domains:
                yield self.F(Kind.STEALER, f"Credentials for {email} captured by infostealer malware", {
                    "websites": domains[:100], "source_detail": "HIBP stealer logs",
                }, severity="critical")


@register
class HibpDomain(_HibpBase):
    name = "hibp-domain"
    description = "Have I Been Pwned: breaches of the site itself (+ breached addresses if domain is verified)"
    targets = (TargetType.DOMAIN,)
    category = "breaches"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        breaches = await ctx.http.get_json(f"{HIBP}/breaches", params={"domain": domain}, headers={"Accept": "application/json"})
        for b in breaches or []:
            data = hibp_breach_data(b)
            data["scope"] = "the website itself was breached"
            yield self.F(Kind.BREACH, b.get("Name") or data["title"], data, severity=breach_severity(data["data_classes"]))
        if not ctx.config.key("hibp"):
            return
        await self.configure_rate(ctx)
        resp = await ctx.http.get(f"{HIBP}/breacheddomain/{domain}", headers=self.headers(ctx))
        if resp.status_code in (401, 403):
            self.note("breached-address search needs the domain to be verified in your HIBP dashboard")
            return
        if resp.status_code == 404:
            return
        ctx.http.check(resp)
        for alias, names in (resp.json() or {}).items():
            email = f"{alias}@{domain}"
            yield self.F(Kind.EMAIL, email, {"breaches": names, "context": "HIBP domain search"},
                         severity="medium")
            for name in names:
                yield self.F(Kind.BREACH, name, {"title": name, "scope": "affects addresses at this domain"},
                             severity="medium", target=email)


@register
class XposedOrNotEmail(Module):
    name = "xposedornot"
    description = "XposedOrNot (free): breaches, exposed data types and risk score for an email"
    targets = (TargetType.EMAIL,)
    category = "breaches"
    rate_limits = {"api.xposedornot.com": 1.2}

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json("https://api.xposedornot.com/v1/breach-analytics", params={"email": email},
                                       retries=3)
        if not data:
            return
        details = ((data.get("ExposedBreaches") or {}) or {}).get("breaches_details") or []
        for b in details:
            classes = [c.strip() for c in (b.get("xposed_data") or "").split(";") if c.strip()]
            yield self.F(Kind.BREACH, b.get("breach", "unknown"), {
                "title": b.get("breach"), "domain": b.get("domain", ""), "breach_date": b.get("xposed_date"),
                "accounts": _int(b.get("xposed_records")), "data_classes": classes,
                "password_risk": b.get("password_risk"), "industry": b.get("industry"),
                "verified": b.get("verified") == "Yes",
                "description": (b.get("details") or "")[:600],
            }, severity=breach_severity(classes) if b.get("password_risk") != "plaintext" else "high")
        metrics = data.get("BreachMetrics") or {}
        risk = (metrics.get("risk") or [{}])[0] if isinstance(metrics, dict) else {}
        if details:
            yield self.F(Kind.INFO, f"XposedOrNot exposure score {risk.get('risk_score', '?')}/100 "
                         f"({risk.get('risk_label', 'unknown')}) across {len(details)} breaches",
                         {"password_strength": (metrics.get("passwords_strength") or [{}])[0],
                          "yearly": (metrics.get("yearwise_details") or [{}])[0]})
        pastes = data.get("PastesSummary") or {}
        if _int(pastes.get("cnt")):
            yield self.F(Kind.PASTE, f"{pastes.get('cnt')} paste(s) (XposedOrNot)",
                         {"domains": pastes.get("domain"), "last": pastes.get("tmpstmp")}, severity="medium")


@register
class XposedOrNotDomain(Module):
    name = "xposedornot-domain"
    description = "XposedOrNot (free): breaches of the site itself"
    targets = (TargetType.DOMAIN,)
    category = "breaches"
    rate_limits = {"api.xposedornot.com": 1.2}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json("https://api.xposedornot.com/v1/breaches", params={"domain": domain})
        for b in (data or {}).get("exposedBreaches") or []:
            if (b.get("domain") or "").lower() != domain:
                continue
            classes = b.get("exposedData") or []
            yield self.F(Kind.BREACH, b.get("breachID", "unknown"), {
                "title": b.get("breachID"), "domain": b.get("domain"), "breach_date": (b.get("breachedDate") or "")[:10],
                "accounts": _int(b.get("exposedRecords")), "data_classes": classes,
                "password_risk": b.get("passwordRisk"), "description": (b.get("exposureDescription") or "")[:600],
                "scope": "the website itself was breached",
            }, severity=breach_severity(classes))


@register
class LeakCheck(Module):
    name = "leakcheck"
    description = "LeakCheck public API (free): breach sources and leaked field types"
    targets = (TargetType.EMAIL, TargetType.USERNAME)
    category = "breaches"
    rate_limits = {"leakcheck.io": 1.5}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json("https://leakcheck.io/api/public", params={"check": target}, retries=2)
        if not data or not data.get("success"):
            err = (data or {}).get("error", "")
            if err and "not found" not in err.lower():
                raise SourceError(f"leakcheck: {err}")
            return
        fields = data.get("fields") or []
        sev = "high" if "password" in fields else "medium"
        for src in data.get("sources") or []:
            yield self.F(Kind.BREACH, src.get("name", "unknown"), {
                "title": src.get("name"), "breach_date": src.get("date") or "", "data_classes": [],
            }, severity=sev)
        yield self.F(Kind.INFO, f"LeakCheck: found in {data.get('found', 0)} leak(s)",
                     {"leaked_fields": fields})


@register
class HudsonRock(Module):
    name = "hudsonrock"
    description = "Hudson Rock Cavalier (free): infostealer malware infections"
    targets = (TargetType.EMAIL, TargetType.USERNAME, TargetType.DOMAIN)
    category = "breaches"
    timeout = 100
    rate_limits = {"cavalier.hudsonrock.com": 1.0}
    BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding]:
        if "@" in target:
            async for f in self._person(f"{self.BASE}/search-by-email", {"email": target}, target, ctx):
                yield f
        elif target == ctx.main_target and ctx.target_type is TargetType.DOMAIN:
            async for f in self._domain(target, ctx):
                yield f
        else:
            async for f in self._person(f"{self.BASE}/search-by-username", {"username": target}, target, ctx):
                yield f

    async def _person(self, url: str, params: dict, target: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(url, params=params, timeout=40, retries=1)
        for s in (data or {}).get("stealers") or []:
            date = (s.get("date_compromised") or "")[:10]
            yield self.F(Kind.STEALER, f"Infostealer infection {date or '(date unknown)'}", {
                "date_compromised": date,
                "stealer_family": s.get("stealer_family") or "",
                "computer_name": s.get("computer_name"), "operating_system": s.get("operating_system"),
                "malware_path": s.get("malware_path"), "antiviruses": s.get("antiviruses") or [],
                "ip": s.get("ip"),
                "corporate_services": s.get("total_corporate_services"),
                "user_services": s.get("total_user_services"),
                "advice": "Credentials saved on that computer are compromised: rotate passwords, revoke sessions.",
            }, severity="critical")

    async def _domain(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        try:
            data = await ctx.http.get_json(f"{self.BASE}/search-by-domain", params={"domain": domain},
                                           timeout=50, retries=0)
        except SourceError as exc:
            raise SourceError(f"hudsonrock: domain search unavailable ({exc}); try again later") from exc
        if not data:
            return
        employees, users = _int(data.get("employees")), _int(data.get("users"))
        third = _int(data.get("third_parties"))
        if employees or users or third:
            sev = "critical" if employees else "high"
            urls = (data.get("data") or {})
            yield self.F(Kind.STEALER, f"{employees} employee(s) and {users} user(s) of {domain} infected by infostealers", {
                "employees": employees, "users": users, "third_parties": third, "total": data.get("total"),
                "top_employee_urls": [u.get("url") for u in (urls.get("employees_urls") or [])[:15]],
                "top_user_urls": [u.get("url") for u in (urls.get("clients_urls") or [])[:15]],
                "advice": "Compromised credentials for these login pages circulate on criminal markets.",
            }, severity=sev)
            for key in ("employees_urls", "clients_urls"):
                for u in urls.get(key) or []:
                    try:
                        host = clean_host((u.get("url") or "").split("//", 1)[-1])
                    except Exception:
                        continue
                    if host and is_subdomain(host, domain):
                        yield self.F(Kind.SUBDOMAIN, host, {"context": "infostealer login URL"})


def _int(value: Any) -> int:
    try:
        return int(str(value).replace(",", ""))
    except (TypeError, ValueError):
        return 0


@register
class EmailPivot(Module):
    name = "email-pivot"
    description = "Breach-check every harvested email address of the domain (enable with --pivot)"
    targets = (TargetType.DOMAIN,)
    category = "breaches"
    stage = 3
    default = False
    timeout = 900

    def enabled_by_options(self, options) -> bool:
        return options.pivot

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        emails = sorted({f.value for f in ctx.results.of_kind(Kind.EMAIL)
                         if f.target is None and is_subdomain(f.value.rpartition("@")[2], domain)})
        if not emails:
            self.note("no on-domain emails to pivot on")
            return
        from echoint.modules.pivot import run_pivots

        emails = emails[: ctx.options.max_pivot]
        names = {TargetType.EMAIL: ["hibp", "xposedornot", "hudsonrock"]}
        failures: dict[str, int] = {}
        hits: set[str] = set()
        async for item in run_pivots(ctx, [(TargetType.EMAIL, e) for e in emails], names, failures):
            if isinstance(item, Finding) and item.kind in (Kind.BREACH.value, Kind.STEALER.value, Kind.PASTE.value):
                hits.add(item.target or "")
            yield item
        for email in hits:
            yield self.F(Kind.EMAIL, email, {"exposed": True}, severity="medium")
        self.note(f"checked {len(emails)} email(s); {len(hits)} exposed"
                  + (f"; failures: {failures}" if failures else ""))
