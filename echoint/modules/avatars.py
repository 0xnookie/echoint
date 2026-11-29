"""Profile pictures: download avatars found by other modules and embed them in the report.

Embedding (data: URIs) keeps reports self-contained and means opening a report does not contact
third-party image hosts. Disable with ``--no-avatars``.
"""

from __future__ import annotations

import base64
from typing import AsyncIterator
from urllib.parse import urljoin, urlsplit

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import CONFIDENCE_RANK, Finding, TargetType
from echoint.modules.base import Context, Module, ScanOptions, register

MAX_BYTES = 400_000
MAX_AVATARS = 16
ALLOWED = {"image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp"}


def sized(url: str) -> str:
    """Ask well-known avatar hosts for a small rendition."""
    host = urlsplit(url).hostname or ""
    if host.endswith("avatars.githubusercontent.com"):
        return url + ("&" if "?" in url else "?") + "s=160"
    if host.endswith("gravatar.com") and "s=" not in url:
        return url + ("&" if "?" in url else "?") + "s=160"
    return url


def avatar_url(f: Finding) -> str | None:
    raw = (f.data.get("avatar") or "").strip()
    if not raw or raw.startswith("data:"):
        return None
    if raw.startswith("//"):
        raw = "https:" + raw
    if not raw.startswith(("http://", "https://")):
        base = f.value if f.value.startswith("http") else ""
        if not base:
            return None
        raw = urljoin(base, raw)
    return raw


@register
class Avatars(Module):
    name = "avatars"
    description = "Profile pictures from accounts, profiles and team pages, embedded in the report"
    targets = (TargetType.PERSON, TargetType.USERNAME, TargetType.EMAIL)
    category = "enrichment"
    stage = 3
    timeout = 120

    def enabled_by_options(self, options: ScanOptions) -> bool:
        return options.avatars

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding]:
        cands = []
        for f in ctx.results:
            url = avatar_url(f)
            if url and not f.data.get("avatar_data"):
                conf = CONFIDENCE_RANK.get(f.data.get("confidence") or "medium", 1)
                cands.append((-(conf + (0 if f.target else 1)), f, url))
        cands.sort(key=lambda c: c[0])
        seen: dict[str, str] = {}
        fetched = 0
        for _, f, url in cands:
            if url not in seen:
                if fetched >= MAX_AVATARS:
                    continue
                fetched += 1
                seen[url] = await self.fetch(ctx, sized(url))
            if seen[url]:
                yield Finding(kind=f.kind, value=f.value, source=self.name, target=f.target,
                              data={"avatar_data": seen[url]})
        if len(cands) > MAX_AVATARS:
            self.note(f"embedded {MAX_AVATARS} of {len(cands)} pictures")

    async def fetch(self, ctx: Context, url: str) -> str:
        try:
            resp = await ctx.http.get(url, headers={"User-Agent": BROWSER_UA, "Accept": "image/*"}, timeout=15,
                                      retries=1)
        except SourceError:
            return ""
        ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
        if resp.status_code != 200 or ctype not in ALLOWED or len(resp.content) > MAX_BYTES or not resp.content:
            return ""
        return f"data:{ctype};base64,{base64.b64encode(resp.content).decode('ascii')}"
