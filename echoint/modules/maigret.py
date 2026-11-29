"""Username presence on thousands of sites, using Maigret's site database (MIT licence, github.com/soxoj/maigret).

The database is downloaded on first use and cached for a week. Sites are checked by popularity (top N,
default 500). Every hit is re-checked with the site's own "unclaimed" test username: a site that also
"finds" a username nobody uses is unreliable, and its hit is dropped. Adult and dating sites are skipped
(sensitive categories).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import quote, urlsplit

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register
from echoint.modules.sites import SITES

DATA_URL = "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json"
CACHE_TTL = 7 * 86400
SKIP_TAGS = {"dating", "porn", "adult", "18+", "nsfw", "erotic", "sex", "webcam", "escort"}
FOUND, MISSING, UNKNOWN = "found", "missing", "unknown"


def cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.environ.get("LOCALAPPDATA") or str(Path.home() / ".cache")
    return Path(base) / "echoint" / "maigret-data.json"


async def load_db(ctx: Context) -> dict | None:
    """Maigret's data.json: a configured path, the weekly cache, or a fresh download."""
    custom = (ctx.config.settings.get("maigret_data") or "").strip()
    if custom:
        return json.loads(Path(custom).read_text(encoding="utf-8"))
    path = cache_path()
    if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
        return json.loads(path.read_text(encoding="utf-8"))
    try:
        resp = await ctx.http.get(DATA_URL, timeout=60, retries=1)
        ctx.http.check(resp)
        data = resp.json()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(resp.text, encoding="utf-8")
        return data
    except (SourceError, ValueError, OSError):
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _fmt(template: str, site: dict, username: str) -> str:
    return (template.replace("{urlMain}", site.get("urlMain", "").rstrip("/"))
            .replace("{urlSubpath}", site.get("urlSubpath", "")).replace("{username}", username))


def resolve_sites(db: dict, top: int) -> list[tuple[str, dict]]:
    """Enabled, non-sensitive sites with engine defaults merged in, most popular first."""
    engines = db.get("engines") or {}
    builtin = {urlsplit(s.url.format(u="x")).hostname.removeprefix("www.") for s in SITES}
    out = []
    for name, raw in (db.get("sites") or {}).items():
        if raw.get("disabled") or SKIP_TAGS & {t.lower() for t in raw.get("tags", [])}:
            continue
        site = dict((engines.get(raw.get("engine")) or {}).get("site") or {})
        site.update(raw)
        if not site.get("url") or (site.get("requestMethod") or "GET").upper() != "GET":
            continue
        host = (urlsplit(site.get("urlMain", "")).hostname or "").removeprefix("www.")
        if host in builtin:
            continue   # already covered by ECHOINT's own detectors
        out.append((name, site))
    out.sort(key=lambda ns: ns[1].get("alexaRank") or 10**9)
    return out[:top]


async def check(site: dict, username: str, ctx: Context) -> str:
    if site.get("regexCheck") and not re.search(site["regexCheck"], username):
        return MISSING
    u = quote(username, safe="")
    probe = _fmt(site.get("urlProbe") or site["url"], site, u)
    headers = {"User-Agent": BROWSER_UA, **(site.get("headers") or {})}
    try:
        resp = await ctx.http.get(probe, headers=headers, timeout=12, retries=0)
    except SourceError:
        return UNKNOWN
    text = resp.text[:400_000] if resp.status_code < 500 else ""
    for marker in (site.get("errors") or {}):
        if marker in text:
            return UNKNOWN   # CAPTCHA, rate limit, login wall
    kind = site.get("checkType") or "status_code"
    if kind == "status_code":
        return FOUND if 200 <= resp.status_code < 300 else MISSING if resp.status_code in (404, 410) else UNKNOWN
    if kind == "message":
        if any(a in text for a in site.get("absenceStrs") or []):
            return MISSING
        presence = site.get("presenseStrs") or []
        if resp.status_code >= 400:
            return MISSING if resp.status_code in (404, 410) else UNKNOWN
        return FOUND if (not presence or any(p in text for p in presence)) else MISSING
    if kind == "response_url":
        return FOUND if resp.status_code == 200 and str(resp.url).rstrip("/") == probe.rstrip("/") else MISSING
    return UNKNOWN


@register
class MaigretSites(Module):
    name = "maigret-sites"
    description = "Account presence on the most popular sites of Maigret's database (top 500 by default), false-positive checked"
    targets = (TargetType.USERNAME,)
    category = "accounts"
    timeout = 420

    async def run(self, username: str, ctx: Context) -> AsyncIterator[Finding]:
        db = await load_db(ctx)
        if not db:
            self.note("Maigret site database unavailable (download failed, no cache)")
            return
        top = int(ctx.config.settings.get("maigret_top") or 500)
        sites = resolve_sites(db, top)
        sem = asyncio.Semaphore(20)
        dropped: list[str] = []

        async def one(name: str, site: dict) -> tuple[str, dict, str]:
            async with sem:
                state = await check(site, username, ctx)
                if state == FOUND and site.get("usernameUnclaimed"):
                    # the site's own "nobody uses this" name must come back missing, else the hit is noise
                    control = await check(site, site["usernameUnclaimed"], ctx)
                    if control != MISSING:
                        dropped.append(name)
                        state = UNKNOWN
                return name, site, state

        hits = 0
        for coro in asyncio.as_completed([one(n, s) for n, s in sites]):
            name, site, state = await coro
            if state != FOUND:
                continue
            hits += 1
            yield self.F(Kind.ACCOUNT, _fmt(site["url"], site, quote(username, safe="")), {
                "site": name, "category": ", ".join((site.get("tags") or [])[:3]),
                "evidence": "live check (Maigret database, control username missing)", "confidence": "medium"})
        self.note(f"checked {len(sites)} sites from Maigret's database: {hits} hit(s)"
                  + (f"; {len(dropped)} unreliable site(s) dropped" if dropped else ""))
