"""Passive subdomain discovery sources."""

from __future__ import annotations

from typing import AsyncIterator

from echoint.core.extract import clean_host, extract_emails, extract_hosts, is_subdomain
from echoint.core.http import AuthError, SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register

D = (TargetType.DOMAIN,)


@register
class CrtSh(Module):
    name = "crtsh"
    description = "Certificate Transparency logs via crt.sh"
    targets = D
    category = "subdomains"
    timeout = 150

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=90, retries=3
        )
        seen: set[str] = set()
        for cert in data or []:
            names = f"{cert.get('name_value', '')}\n{cert.get('common_name', '')}"
            for raw in names.split("\n"):
                raw = raw.strip()
                if not raw:
                    continue
                if "@" in raw:
                    for email in extract_emails(raw, domain):
                        if email not in seen:
                            seen.add(email)
                            yield self.F(Kind.EMAIL, email, {"context": "certificate SAN/CN"})
                    continue
                host = clean_host(raw)
                if host not in seen and is_subdomain(host, domain):
                    seen.add(host)
                    yield self.F(Kind.SUBDOMAIN, host)


@register
class CertSpotter(Module):
    name = "certspotter"
    description = "Certificate Transparency issuances via SSLMate Cert Spotter"
    targets = D
    category = "subdomains"
    optional_key = "certspotter"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        headers = {}
        if key := self.key(ctx):
            headers["Authorization"] = f"Bearer {key}"
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        seen: set[str] = set()
        for _page in range(10):
            resp = await ctx.http.get("https://api.certspotter.com/v1/issuances", params=params, headers=headers)
            if resp.status_code == 429:
                self.note("rate limited by Cert Spotter (free tier); results may be partial")
                break
            ctx.http.check(resp)
            batch = resp.json()
            if not batch:
                break
            for cert in batch:
                for raw in cert.get("dns_names", []):
                    host = clean_host(raw)
                    if host not in seen and is_subdomain(host, domain):
                        seen.add(host)
                        yield self.F(Kind.SUBDOMAIN, host)
            params["after"] = batch[-1]["id"]


@register
class HackerTarget(Module):
    name = "hackertarget"
    description = "HackerTarget host search (subdomains + IPs)"
    targets = D
    category = "subdomains"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        text = await ctx.http.get_text("https://api.hackertarget.com/hostsearch/", params={"q": domain})
        text = (text or "").strip()
        if not text or text.lower().startswith(("error", "api count exceeded", "no records")):
            if "exceeded" in text.lower():
                raise SourceError("hackertarget: daily free quota exceeded")
            return
        for line in text.splitlines():
            host, _, ip = line.partition(",")
            host = clean_host(host)
            if is_subdomain(host, domain):
                yield self.F(Kind.SUBDOMAIN, host, {"ips": [ip.strip()]} if ip.strip() else {})


@register
class UrlScan(Module):
    name = "urlscan"
    description = "urlscan.io historic scans (subdomains, IPs, ASNs, page titles)"
    targets = D
    category = "subdomains"
    optional_key = "urlscan"
    rate_limits = {"urlscan.io": 1.0}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        headers = {}
        key = self.key(ctx)
        if key:
            headers["API-Key"] = key
        params = {"q": f"domain:{domain}", "size": 1000 if key else 100}
        data = await ctx.http.get_json("https://urlscan.io/api/v1/search/", params=params, headers=headers)
        urls = 0
        for res in (data or {}).get("results", []):
            page = res.get("page", {}) or {}
            task = res.get("task", {}) or {}
            for host in {clean_host(page.get("domain", "")), clean_host(task.get("domain", ""))}:
                if host and is_subdomain(host, domain):
                    info = {k: page[k] for k in ("ip", "asn", "asnname", "server", "country") if page.get(k)}
                    if "ip" in info:
                        info["ips"] = [info.pop("ip")]
                    yield self.F(Kind.SUBDOMAIN, host, info)
            page_url = page.get("url") or task.get("url")
            host = clean_host(page.get("domain", ""))
            if page_url and host and is_subdomain(host, domain) and urls < ctx.options.limit:
                urls += 1
                yield self.F(Kind.URL, page_url, {
                    "category": "scanned-page",
                    "title": page.get("title", ""),
                    "status": page.get("status"),
                    "seen": task.get("time", "")[:10],
                    "scan": res.get("result", "").replace("/api/v1/result/", "/result/"),
                })


@register
class RapidDNS(Module):
    name = "rapiddns"
    description = "RapidDNS subdomain database"
    targets = D
    category = "subdomains"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        from echoint.core.http import BROWSER_UA

        text = await ctx.http.get_text(
            f"https://rapiddns.io/subdomain/{domain}", params={"full": "1"}, headers={"User-Agent": BROWSER_UA},
            timeout=45,
        )
        for host in sorted(extract_hosts(text or "", domain)):
            yield self.F(Kind.SUBDOMAIN, host)


@register
class OTX(Module):
    name = "otx"
    description = "AlienVault OTX passive DNS"
    targets = D
    category = "subdomains"
    optional_key = "otx"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        headers = {"X-OTX-API-KEY": k} if (k := self.key(ctx)) else {}
        resp = await ctx.http.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", headers=headers, retries=1,
        )
        if resp.status_code == 429 and not headers:
            raise AuthError("otx: anonymous access is rate limited - add an 'otx' API key (free)")
        ctx.http.check(resp)
        for rec in resp.json().get("passive_dns", []):
            host = clean_host(rec.get("hostname", ""))
            if not is_subdomain(host, domain):
                continue
            data = {}
            if rec.get("record_type") in ("A", "AAAA") and rec.get("address"):
                data["ips"] = [rec["address"]]
            yield self.F(Kind.SUBDOMAIN, host, data)


@register
class VirusTotal(Module):
    name = "virustotal"
    description = "VirusTotal subdomain relationships"
    targets = D
    category = "subdomains"
    requires_key = "virustotal"
    rate_limits = {"www.virustotal.com": 15.0}  # free tier: 4 requests/minute

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        url: str | None = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40"
        headers = {"x-apikey": self.key(ctx) or ""}
        pages = 0
        while url and pages < 5:
            pages += 1
            data = await ctx.http.get_json(url, headers=headers)
            if not data:
                break
            for item in data.get("data", []):
                host = clean_host(item.get("id", ""))
                if is_subdomain(host, domain):
                    yield self.F(Kind.SUBDOMAIN, host)
            url = (data.get("links") or {}).get("next")


@register
class SecurityTrails(Module):
    name = "securitytrails"
    description = "SecurityTrails subdomain inventory"
    targets = D
    category = "subdomains"
    requires_key = "securitytrails"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            params={"children_only": "false"},
            headers={"APIKEY": self.key(ctx) or "", "Accept": "application/json"},
        )
        for label in (data or {}).get("subdomains", []):
            yield self.F(Kind.SUBDOMAIN, f"{label}.{domain}")


@register
class ShodanDNS(Module):
    name = "shodan-dns"
    description = "Shodan DNS database (subdomains and records)"
    targets = D
    category = "subdomains"
    requires_key = "shodan"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(
            f"https://api.shodan.io/dns/domain/{domain}", params={"key": self.key(ctx)}
        )
        for rec in (data or {}).get("data", []):
            label = rec.get("subdomain", "")
            host = f"{label}.{domain}" if label else domain
            info = {}
            if rec.get("type") in ("A", "AAAA") and rec.get("value"):
                info["ips"] = [rec["value"]]
            yield self.F(Kind.SUBDOMAIN, host, info)
        for label in (data or {}).get("subdomains", []):
            yield self.F(Kind.SUBDOMAIN, f"{label}.{domain}")
