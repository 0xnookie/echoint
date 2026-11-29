"""Async DNS helper built on dnspython."""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
from typing import Iterable

import dns.asyncresolver
import dns.exception
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.zone

FALLBACK_NAMESERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


class Resolver:
    def __init__(
        self,
        nameservers: Iterable[str] | None = None,
        timeout: float = 5.0,
        concurrency: int = 50,
    ) -> None:
        nameservers = [n for n in (nameservers or []) if n]
        try:
            res = dns.asyncresolver.Resolver(configure=not nameservers)
            if not res.nameservers:
                raise dns.resolver.NoResolverConfiguration
        except Exception:
            res = dns.asyncresolver.Resolver(configure=False)
            nameservers = nameservers or FALLBACK_NAMESERVERS
        if nameservers:
            res.nameservers = list(nameservers)
        res.lifetime = timeout
        res.timeout = min(timeout, 3.0)
        self._res = res
        self._sem = asyncio.Semaphore(concurrency)
        self.timeout = timeout

    @property
    def nameservers(self) -> list[str]:
        return [str(n) for n in self._res.nameservers]

    async def query(self, name: str, rtype: str) -> list[str]:
        """Return the textual answers for *name*/*rtype*; empty list on NXDOMAIN/NoAnswer/timeout."""
        async with self._sem:
            try:
                answer = await self._res.resolve(name, rtype, raise_on_no_answer=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout,
                    dns.resolver.NoAnswer, dns.name.LabelTooLong, dns.name.EmptyLabel,
                    dns.resolver.YXDOMAIN):
                return []
            except dns.exception.DNSException:
                return []
        if answer.rrset is None:
            return []
        out = []
        for rr in answer.rrset:
            if rtype == "TXT":
                out.append(b"".join(rr.strings).decode("utf-8", "replace"))
            else:
                out.append(rr.to_text().rstrip("."))
        return out

    async def exists(self, name: str) -> bool | None:
        """True if the name exists, False on NXDOMAIN, None if unknown (timeout)."""
        async with self._sem:
            try:
                await self._res.resolve(name, "A", raise_on_no_answer=False)
                return True
            except dns.resolver.NXDOMAIN:
                return False
            except dns.exception.DNSException:
                return None

    async def resolve_host(self, name: str) -> dict[str, list[str]]:
        a, aaaa, cname = await asyncio.gather(
            self.query(name, "A"), self.query(name, "AAAA"), self.query(name, "CNAME")
        )
        return {"a": a, "aaaa": aaaa, "cname": cname}

    async def ptr(self, ip: str) -> list[str]:
        try:
            rev = dns.reversename.from_address(ip).to_text()
        except (ValueError, dns.exception.SyntaxError):
            return []
        return await self.query(rev, "PTR")

    async def wildcard_ips(self, domain: str) -> set[str]:
        """Resolve two random labels; IPs returned for both indicate wildcard DNS."""
        probes = [f"echoint-{secrets.token_hex(6)}.{domain}" for _ in range(2)]
        results = await asyncio.gather(*(self.query(p, "A") for p in probes))
        if all(results):
            return set(results[0]) | set(results[1])
        return set()

    async def asn_lookup(self, ip: str) -> dict[str, str] | None:
        """Team Cymru IP-to-ASN mapping over DNS (no API key, no HTTP limits)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 4:
            qname = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
        else:
            nibbles = addr.exploded.replace(":", "")
            qname = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
        txt = await self.query(qname, "TXT")
        if not txt:
            return None
        parts = [p.strip() for p in txt[0].split("|")]
        if len(parts) < 3:
            return None
        asn = parts[0].split()[0]
        return {"asn": asn, "prefix": parts[1], "country": parts[2], "registry": parts[3] if len(parts) > 3 else ""}

    async def asn_name(self, asn: str) -> str:
        txt = await self.query(f"AS{asn}.asn.cymru.com", "TXT")
        if not txt:
            return ""
        parts = [p.strip() for p in txt[0].split("|")]
        return parts[-1] if parts else ""

    async def axfr(self, nameserver_ip: str, domain: str, timeout: float = 8.0) -> list[str] | None:
        """Attempt a zone transfer. Returns hostnames on success, None if refused/failed."""

        def _do() -> list[str] | None:
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(nameserver_ip, domain, lifetime=timeout, timeout=timeout))
            except Exception:
                return None
            names = []
            for name in zone.nodes.keys():
                rel = name.to_text()
                names.append(domain if rel == "@" else f"{rel}.{domain}")
            return names

        try:
            return await asyncio.wait_for(asyncio.to_thread(_do), timeout + 2)
        except (asyncio.TimeoutError, Exception):
            return None
