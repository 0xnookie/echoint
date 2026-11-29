"""Web archives: Wayback Machine and Common Crawl."""

from __future__ import annotations

import json
from typing import AsyncIterator
from urllib.parse import urlsplit

from echoint.core.extract import classify_url, clean_host, extract_emails, is_subdomain
from echoint.core.http import SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register

CDX = "https://web.archive.org/cdx/search/cdx"
CATEGORY_CAPS = {"secret-in-url": 500, "sensitive-file": 500, "endpoint": 150, "document": 250, "parameterized": 60}


def fmt_ts(ts: str) -> str:
    if len(ts) >= 8 and ts[:8].isdigit():
        return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}"
    return ts


def _cdx_rows(payload: list | None) -> list[list[str]]:
    if not payload or len(payload) < 2:
        return []
    return payload[1:]  # first row is the header


class UrlHarvest:
    """Shared processing of archived URL lists."""

    def __init__(self, module: Module, domain: str, limit: int) -> None:
        self.module = module
        self.domain = domain
        self.limit = limit
        self.hosts: set[str] = set()
        self.emails: set[str] = set()
        self.counts: dict[str, int] = {}
        self.total = 0

    def process(self, url: str, ts: str, status: str, mime: str, archive_link: str | None) -> list[Finding]:
        out: list[Finding] = []
        self.total += 1
        try:
            host = clean_host(urlsplit(url).hostname or "")
        except ValueError:
            return out
        if host and is_subdomain(host, self.domain) and host not in self.hosts:
            self.hosts.add(host)
            out.append(self.module.F(Kind.SUBDOMAIN, host))
        for email in extract_emails(url, self.domain):
            if email not in self.emails:
                self.emails.add(email)
                out.append(self.module.F(Kind.EMAIL, email, {"context": "archived URL"}))
        cls = classify_url(url)
        if cls:
            category, severity = cls
            n = self.counts.get(category, 0)
            if n < CATEGORY_CAPS.get(category, 100):
                self.counts[category] = n + 1
                data = {"category": category, "first_seen": fmt_ts(ts), "status": status, "mime": mime}
                if archive_link:
                    data["archive"] = archive_link
                out.append(self.module.F(Kind.URL, url, data, severity=severity))
            else:
                self.counts[category] = n + 1
        return out


@register
class Wayback(Module):
    name = "wayback"
    description = "Wayback Machine: archived URLs, forgotten files, subdomains, capture history"
    targets = (TargetType.DOMAIN,)
    category = "archives"
    timeout = 240
    rate_limits = {"web.archive.org": 1.0}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        # 1) capture history of the domain itself (one row per year)
        history = await ctx.http.get_json(
            CDX, params={"url": domain, "output": "json", "fl": "timestamp,statuscode", "collapse": "timestamp:4"},
            timeout=60,
        )
        years = [r[0][:4] for r in _cdx_rows(history)]
        last = None
        if years:
            latest = await ctx.http.get_json(
                CDX, params={"url": domain, "output": "json", "fl": "timestamp", "limit": "-1", "fastLatest": "true"},
                timeout=60, retries=1,
            )
            rows = _cdx_rows(latest)
            last = rows[-1][0] if rows else None

        # 2) every unique archived URL across the domain and its subdomains
        harvest = UrlHarvest(self, domain, ctx.options.limit)
        common = {"output": "json", "collapse": "urlkey", "fl": "original,timestamp,statuscode,mimetype",
                  "limit": str(ctx.options.wayback_limit)}
        try:
            # Domain-wide listing (all subdomains). Very large domains make the CDX server time out (504).
            listing = await ctx.http.get_json(CDX, params={"url": f"*.{domain}", **common}, timeout=90, retries=0)
        except SourceError as exc:
            self.note(f"domain-wide listing failed ({exc}); fell back to {domain}/* only")
            listing = await ctx.http.get_json(CDX, params={"url": f"{domain}/*", **common}, timeout=120, retries=1)
        for row in _cdx_rows(listing):
            if len(row) < 4:
                continue
            url, ts, status, mime = row[:4]
            link = f"https://web.archive.org/web/{ts}/{url}"
            for f in harvest.process(url, ts, status, mime, link):
                yield f

        if years or harvest.total:
            first_ts = _cdx_rows(history)[0][0] if years else ""
            yield self.F(Kind.ARCHIVE, f"web.archive.org: {domain}", {
                "first_capture": fmt_ts(first_ts) if first_ts else None,
                "last_capture": fmt_ts(last) if last else None,
                "years_with_captures": years,
                "unique_urls": harvest.total,
                "url_limit_reached": harvest.total >= ctx.options.wayback_limit,
                "hosts_seen": len(harvest.hosts),
                "interesting": dict(harvest.counts),
                "browse": f"https://web.archive.org/web/*/{domain}*",
            })
        if harvest.total >= ctx.options.wayback_limit:
            self.note(f"URL listing capped at {ctx.options.wayback_limit} (raise with --wayback-limit)")


@register
class CommonCrawl(Module):
    name = "commoncrawl"
    description = "Common Crawl index (latest crawl): URLs and subdomains"
    targets = (TargetType.DOMAIN,)
    category = "archives"
    timeout = 180
    rate_limits = {"index.commoncrawl.org": 1.0}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        indexes = await ctx.http.get_json("https://index.commoncrawl.org/collinfo.json", timeout=30)
        if not indexes:
            raise SourceError("commoncrawl: no index list")
        api = indexes[0]["cdx-api"]
        resp = await ctx.http.get(
            api,
            params={"url": f"*.{domain}", "output": "json", "fl": "url,timestamp,status,mime",
                    "limit": str(max(ctx.options.limit * 4, 1000))},
            timeout=90, retries=3,
        )
        if resp.status_code == 404:
            return  # "No Captures found"
        ctx.http.check(resp)
        harvest = UrlHarvest(self, domain, ctx.options.limit)
        for line in resp.text.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            for f in harvest.process(rec.get("url", ""), rec.get("timestamp", ""), rec.get("status", ""),
                                     rec.get("mime", ""), None):
                yield f
        self.note(f"index {indexes[0].get('id')}: {harvest.total} captures")


# Platforms that block live account checks but are well archived.
ARCHIVED_PROFILES: list[tuple[str, list[str]]] = [  # CDX canonicalises trailing slashes
    ("Twitter / X", ["twitter.com/{u}", "x.com/{u}"]),
    ("Instagram", ["instagram.com/{u}"]),
    ("Facebook", ["facebook.com/{u}"]),
    ("TikTok", ["tiktok.com/@{u}"]),
    ("YouTube", ["youtube.com/@{u}", "youtube.com/user/{u}", "youtube.com/c/{u}"]),
    ("Reddit", ["reddit.com/user/{u}", "reddit.com/u/{u}"]),
    ("LinkedIn", ["linkedin.com/in/{u}"]),
    ("Pinterest", ["pinterest.com/{u}"]),
    ("Medium", ["medium.com/@{u}"]),
    ("Threads", ["threads.net/@{u}"]),
    ("Twitch", ["twitch.tv/{u}"]),
    ("Snapchat", ["snapchat.com/add/{u}"]),
    ("MySpace", ["myspace.com/{u}"]),
    ("Google+", ["plus.google.com/+{u}"]),
    ("Flickr", ["flickr.com/people/{u}", "flickr.com/photos/{u}"]),
    ("Tumblr", ["{u}.tumblr.com"]),
]


@register
class WaybackProfiles(Module):
    name = "wayback-profiles"
    description = "Wayback Machine evidence of profiles on platforms that block live checks"
    targets = (TargetType.USERNAME,)
    category = "accounts"
    timeout = 240
    rate_limits = {"web.archive.org": 1.5}

    async def run(self, username: str, ctx: Context) -> AsyncIterator[Finding]:
        import asyncio

        failures = 0
        sem = asyncio.Semaphore(3)  # overlap slow CDX responses; the host rate limit still spaces requests

        async def lookup(url: str) -> list[list[str]] | None:
            async with sem:
                try:
                    payload = await ctx.http.get_json(
                        CDX,
                        params={"url": url, "output": "json", "fl": "timestamp,original",
                                "filter": "statuscode:200", "collapse": "timestamp:6", "limit": "600"},
                        timeout=30, retries=1,
                    )
                except SourceError:
                    return None
                return _cdx_rows(payload)

        jobs = [(platform, pattern.format(u=username)) for platform, patterns in ARCHIVED_PROFILES for pattern in patterns]
        answers = await asyncio.gather(*(lookup(url) for _, url in jobs))
        by_platform: dict[str, list[tuple[str, list[list[str]]]]] = {}
        for (platform, url), rows in zip(jobs, answers):
            if rows is None:
                failures += 1
                continue
            by_platform.setdefault(platform, []).append((url, rows))
        for platform, _patterns in ARCHIVED_PROFILES:
            months: set[str] = set()
            hit_url = None
            for url, rows in by_platform.get(platform, []):
                if rows:
                    months.update(r[0][:6] for r in rows)
                    hit_url = hit_url or "https://" + url
            if not months:
                continue
            ordered = sorted(months)
            yield self.F(Kind.ACCOUNT, hit_url or platform, {
                "site": platform,
                "evidence": "archived profile page (Wayback Machine)",
                "first_archived": f"{ordered[0][:4]}-{ordered[0][4:6]}",
                "last_archived": f"{ordered[-1][:4]}-{ordered[-1][4:6]}",
                "months_archived": len(ordered),
                "archive": f"https://web.archive.org/web/*/{hit_url.removeprefix('https://')}" if hit_url else "",
                "confidence": "historical - account may be renamed, deleted or a different person",
            })
        if failures:
            self.note(f"{failures} archive lookups failed")
