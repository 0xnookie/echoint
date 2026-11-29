"""Enrichment stages for domain scans: resolution, takeover checks, IP/ASN/port enrichment."""

from __future__ import annotations

import asyncio
from collections import Counter
from typing import AsyncIterator

from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, ScanOptions, register
from echoint.modules.ip import internetdb, internetdb_findings

# CNAME targets commonly vulnerable to takeover when the referenced resource no longer exists.
TAKEOVER_SUFFIXES = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3", "s3-website": "AWS S3", "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk", "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure", "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob", "azureedge.net": "Azure CDN", "azurefd.net": "Azure Front Door",
    "ghost.io": "Ghost", "pantheonsite.io": "Pantheon", "surge.sh": "Surge", "bitbucket.io": "Bitbucket",
    "myshopify.com": "Shopify", "zendesk.com": "Zendesk", "readme.io": "ReadMe", "netlify.app": "Netlify",
    "netlify.com": "Netlify", "fly.dev": "Fly.io", "vercel.app": "Vercel", "helpscoutdocs.com": "Help Scout",
    "wordpress.com": "WordPress.com", "teamwork.com": "Teamwork", "unbouncepages.com": "Unbounce",
    "webflow.io": "Webflow", "statuspage.io": "Statuspage", "uservoice.com": "UserVoice",
    "freshdesk.com": "Freshdesk", "helpjuice.com": "Helpjuice", "intercom.help": "Intercom",
    "launchrock.com": "LaunchRock", "smartling.com": "Smartling", "tictail.com": "Tictail",
    "cargocollective.com": "Cargo", "feedpress.me": "FeedPress", "airee.ru": "Airee",
    "agilecrm.com": "Agile CRM", "strikinglydns.com": "Strikingly", "wixdns.net": "Wix",
    "simplebooklet.com": "Simplebooklet", "kinsta.cloud": "Kinsta", "gitbook.io": "GitBook",
}


def takeover_service(cname: str) -> str | None:
    cname = cname.lower().rstrip(".")
    for suffix, service in TAKEOVER_SUFFIXES.items():
        if cname.endswith(suffix) or f".{suffix}" in cname:
            return service
    return None


@register
class Resolve(Module):
    name = "resolve"
    description = "Resolve discovered hosts (A/AAAA/CNAME), flag wildcard DNS and dangling CNAMEs"
    targets = (TargetType.DOMAIN,)
    category = "enrichment"
    stage = 2
    timeout = 600

    def enabled_by_options(self, options: ScanOptions) -> bool:
        return options.resolve

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        hosts = sorted({f.value for f in ctx.results.of_kind(Kind.SUBDOMAIN)} | {domain})
        if len(hosts) > ctx.options.max_resolve:
            self.note(f"resolving first {ctx.options.max_resolve} of {len(hosts)} hosts (--max-resolve)")
            hosts = hosts[: ctx.options.max_resolve]
        wildcard = await ctx.dns.wildcard_ips(domain)
        if wildcard:
            yield self.F(Kind.INFO, f"Wildcard DNS: *.{domain} resolves to {', '.join(sorted(wildcard))}",
                         {"ips": sorted(wildcard), "note": "hosts resolving only to these IPs are marked wildcard"})

        results = await asyncio.gather(*(ctx.dns.resolve_host(h) for h in hosts))
        live = 0
        for host, rec in zip(hosts, results):
            ips = rec["a"] + rec["aaaa"]
            data: dict = {"resolved": bool(ips)}
            if ips:
                data["ips"] = ips
                live += 1
            if rec["cname"]:
                data["cname"] = rec["cname"]
            if ips and wildcard and set(rec["a"]) <= wildcard and host != domain:
                data["wildcard"] = True
            yield self.F(Kind.SUBDOMAIN, host, data)
            for ip in ips:
                yield self.F(Kind.IP, ip, {"hostnames": [host]})
            if rec["cname"] and not ips:
                target = rec["cname"][-1]
                service = takeover_service(target)
                exists = await ctx.dns.exists(target)
                if service and exists is False:
                    yield self.F(Kind.ISSUE, f"Possible subdomain takeover: {host}", {
                        "category": "takeover", "cname": target, "service": service,
                        "detail": f"CNAME points to a non-existent {service} resource. Verify manually; "
                                  f"if confirmed, an attacker could claim it and serve content on {host}.",
                    }, severity="high")
                elif exists is False:
                    yield self.F(Kind.ISSUE, f"Dangling CNAME: {host} -> {target}", {
                        "category": "dns", "cname": target,
                        "detail": "CNAME target does not exist (NXDOMAIN).",
                    }, severity="low")
        self.note(f"{live}/{len(hosts)} hosts resolve")


@register
class IpEnrich(Module):
    name = "ip-enrich"
    description = "Enrich resolved IPs: ASN/owner (Team Cymru DNS) and open ports/CVEs (Shodan InternetDB)"
    targets = (TargetType.DOMAIN,)
    category = "enrichment"
    stage = 3
    timeout = 600

    def enabled_by_options(self, options: ScanOptions) -> bool:
        return options.enrich

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        ip_findings = ctx.results.of_kind(Kind.IP)
        weight = Counter({f.value: len(f.data.get("hostnames", [])) for f in ip_findings})
        ips = [ip for ip, _ in weight.most_common(ctx.options.max_enrich_ips)]
        if not ips:
            return
        if len(ip_findings) > len(ips):
            self.note(f"enriched {len(ips)} of {len(ip_findings)} IPs (--max-enrich-ips)")

        asn_names: dict[str, str] = {}

        async def one(ip: str) -> list[Finding]:
            out: list[Finding] = []
            asn = await ctx.dns.asn_lookup(ip)
            if asn:
                if asn["asn"] not in asn_names:
                    asn_names[asn["asn"]] = await ctx.dns.asn_name(asn["asn"])
                label = f"AS{asn['asn']} {asn_names[asn['asn']]}".strip()
                out.append(self.F(Kind.IP, ip, {"asn": label, "country": asn["country"]}))
                out.append(self.F(Kind.NETWORK, label, {"prefixes": [asn["prefix"]], "ips": [ip],
                                                        "country": asn["country"]}))
            try:
                data = await internetdb(ip, ctx)
            except Exception:
                data = None
            if data:
                out.append(self.F(Kind.IP, ip, {"ports": data.get("ports", []), "tags": data.get("tags", [])}))
                hosts = ctx.results.get(Kind.IP, ip)
                for f in internetdb_findings(self, ip, data, skip_cdn_ports=True):
                    if f.kind == Kind.HOSTNAME.value:
                        continue  # Shodan hostnames for shared IPs are noisy in domain context
                    if f.kind in (Kind.PORT.value, Kind.ISSUE.value) and hosts:
                        f.data["hostnames"] = hosts.data.get("hostnames", [])[:5]
                    out.append(f)
            return out

        sem = asyncio.Semaphore(10)

        async def guarded(ip: str) -> list[Finding]:
            async with sem:
                return await one(ip)

        for coro in asyncio.as_completed([guarded(ip) for ip in ips]):
            for f in await coro:
                yield f
