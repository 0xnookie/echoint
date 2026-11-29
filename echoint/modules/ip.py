"""IP address intelligence: open ports & CVEs, geolocation, ownership, reverse DNS, co-hosted sites."""

from __future__ import annotations

from typing import AsyncIterator

from echoint.core.http import SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register
from echoint.modules.dnsintel import _vcard, _walk_entities

I = (TargetType.IP,)


async def internetdb(ip: str, ctx: Context) -> dict | None:
    return await ctx.http.get_json(f"https://internetdb.shodan.io/{ip}", none_on=(404,), retries=2)


def hostport(ip: str, port: int | str) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def vuln_findings(mod: Module, ip: str, cves: list[str], hostnames: list[str] | None = None) -> list[Finding]:
    """Shodan infers CVEs from version banners (unverified), so each CVE is 'low' and one summary
    issue per IP carries the weight - otherwise an old Apache banner floods the report."""
    if not cves:
        return []
    out = [mod.F(Kind.VULN, cve, {"ips": [ip], "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                                   "note": "inferred from service banner by Shodan - unverified"}, severity="low")
           for cve in cves]
    newest = sorted(cves, key=lambda c: tuple(int(x) for x in c.split("-")[1:3] if x.isdigit()), reverse=True)[:5]
    out.append(mod.F(Kind.ISSUE, f"{len(cves)} potential CVE(s) on {ip}", {
        "category": "vulnerability", "ip": ip, "hostnames": hostnames or [], "newest": newest,
        "detail": "Banner-based matches from Shodan; confirm versions before acting. Newest: " + ", ".join(newest),
    }, severity="medium"))
    return out


def internetdb_findings(mod: Module, ip: str, data: dict, skip_cdn_ports: bool = False) -> list[Finding]:
    out = []
    cdn = "cdn" in (data.get("tags") or [])
    if not (cdn and skip_cdn_ports):  # CDN edge IPs expose the provider's ports, not the target's
        for port in data.get("ports", []):
            out.append(mod.F(Kind.PORT, hostport(ip, port), {"ip": ip, "port": port}))
    out.extend(vuln_findings(mod, ip, data.get("vulns", [])))
    for host in data.get("hostnames", []):
        out.append(mod.F(Kind.HOSTNAME, host, {"ip": ip, "via": "Shodan"}))
    for cpe in data.get("cpes", []):
        out.append(mod.F(Kind.TECH, cpe, {"category": "service", "ip": ip}))
    return out


@register
class InternetDB(Module):
    name = "internetdb"
    description = "Shodan InternetDB (free): open ports, CVEs, hostnames, CPEs, tags"
    targets = I
    category = "infrastructure"

    async def run(self, ip: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await internetdb(ip, ctx)
        if not data:
            self.note("no Shodan data for this IP")
            return
        yield self.F(Kind.IP, ip, {"ports": data.get("ports", []), "tags": data.get("tags", []),
                                   "vulns": len(data.get("vulns", []))})
        for f in internetdb_findings(self, ip, data):
            yield f


@register
class IpInfo(Module):
    name = "ipinfo"
    description = "ipinfo.io geolocation, ASN and organisation"
    targets = I
    category = "infrastructure"
    optional_key = "ipinfo"

    async def run(self, ip: str, ctx: Context) -> AsyncIterator[Finding]:
        params = {"token": k} if (k := self.key(ctx)) else None
        data = await ctx.http.get_json(f"https://ipinfo.io/{ip}/json", params=params)
        if not data or data.get("bogon"):
            yield self.F(Kind.INFO, f"{ip} is a private/reserved (bogon) address")
            return
        yield self.F(Kind.NETWORK, data.get("org") or "unknown network", {
            "ip": ip, "city": data.get("city"), "region": data.get("region"), "country": data.get("country"),
            "location": data.get("loc"), "timezone": data.get("timezone"), "hostname": data.get("hostname"),
            "postal": data.get("postal"),
        })
        if data.get("hostname"):
            yield self.F(Kind.HOSTNAME, data["hostname"], {"ip": ip, "via": "ipinfo"})


@register
class RdapIp(Module):
    name = "rdap-ip"
    description = "Regional Internet Registry RDAP: netblock owner, CIDR, abuse contact"
    targets = I
    category = "infrastructure"

    async def run(self, ip: str, ctx: Context) -> AsyncIterator[Finding]:
        doc = await ctx.http.get_json(f"https://rdap.org/ip/{ip}")
        if not doc:
            return
        cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in doc.get("cidr0_cidrs", [])]
        info = {
            "handle": doc.get("handle"), "name": doc.get("name"), "type": doc.get("type"),
            "range": f"{doc.get('startAddress')} - {doc.get('endAddress')}", "cidr": cidrs,
            "country": doc.get("country"), "parent": doc.get("parentHandle"),
        }
        for ent in _walk_entities(doc.get("entities", [])):
            roles = ent.get("roles", [])
            if "registrant" in roles and _vcard(ent, "fn"):
                info["owner"] = _vcard(ent, "fn")
            if "abuse" in roles and _vcard(ent, "email"):
                info["abuse_email"] = _vcard(ent, "email")
        yield self.F(Kind.NETWORK, f"{info.get('name') or info.get('handle')} ({', '.join(cidrs) or info['range']})",
                     {k: v for k, v in info.items() if v})


@register
class ReverseDns(Module):
    name = "ptr"
    description = "Reverse DNS (PTR) and Team Cymru ASN lookup over DNS"
    targets = I
    category = "infrastructure"

    async def run(self, ip: str, ctx: Context) -> AsyncIterator[Finding]:
        for host in await ctx.dns.ptr(ip):
            yield self.F(Kind.HOSTNAME, host, {"ip": ip, "via": "PTR"})
        asn = await ctx.dns.asn_lookup(ip)
        if asn:
            name = await ctx.dns.asn_name(asn["asn"])
            yield self.F(Kind.NETWORK, f"AS{asn['asn']} {name}".strip(), {"prefixes": [asn["prefix"]],
                         "country": asn["country"], "registry": asn["registry"], "ips": [ip]})


@register
class ReverseIp(Module):
    name = "reverse-ip"
    description = "Domains hosted on the same IP (HackerTarget reverse IP)"
    targets = I
    category = "infrastructure"

    async def run(self, ip: str, ctx: Context) -> AsyncIterator[Finding]:
        text = (await ctx.http.get_text("https://api.hackertarget.com/reverseiplookup/", params={"q": ip}) or "").strip()
        low = text.lower()
        if "exceeded" in low:
            raise SourceError("hackertarget: daily free quota exceeded")
        if not text or low.startswith(("error", "no dns a records", "no records")):
            return
        hosts = [h.strip() for h in text.splitlines() if h.strip()]
        for host in hosts[: ctx.options.limit]:
            yield self.F(Kind.HOSTNAME, host, {"ip": ip, "via": "co-hosted (reverse IP)"})
        if len(hosts) > ctx.options.limit:
            self.note(f"{len(hosts)} co-hosted domains, showing {ctx.options.limit}")


@register
class ShodanHost(Module):
    name = "shodan"
    description = "Shodan host details: services, banners, products, CVEs"
    targets = I
    category = "infrastructure"
    requires_key = "shodan"

    async def run(self, ip: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(f"https://api.shodan.io/shodan/host/{ip}", params={"key": self.key(ctx)})
        if not data:
            return
        yield self.F(Kind.NETWORK, data.get("org") or data.get("isp") or "unknown", {
            "ip": ip, "asn": data.get("asn"), "isp": data.get("isp"), "country": data.get("country_name"),
            "city": data.get("city"), "os": data.get("os"), "last_update": (data.get("last_update") or "")[:10],
        })
        for svc in data.get("data", []):
            http = svc.get("http") or {}
            yield self.F(Kind.PORT, hostport(ip, svc.get("port")), {
                "ip": ip, "port": svc.get("port"), "transport": svc.get("transport"),
                "product": " ".join(x for x in (svc.get("product"), svc.get("version")) if x),
                "http_title": http.get("title"), "seen": (svc.get("timestamp") or "")[:10],
            })
        for f in vuln_findings(self, ip, list(data.get("vulns", [])), data.get("hostnames")):
            yield f
        for host in data.get("hostnames", []):
            yield self.F(Kind.HOSTNAME, host, {"ip": ip, "via": "Shodan"})
