"""Web search providers.

API providers (Brave, Serper, SerpAPI, Exa, Tavily, a SearXNG instance) are reliable and used when configured.
Google's Programmable Search JSON API is kept for existing keys only: it takes no new customers and shuts
down on 2027-01-01. Bing's search APIs were retired in August 2025.
HTML scraping of Bing/DuckDuckGo is opt-in: both engines serve CAPTCHAs or deliberately irrelevant
("poisoned") results to scripted clients, so scraped results are always filtered for relevance.
"""

from __future__ import annotations

import base64
import html
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, unquote, urlsplit

from echoint.core.http import BROWSER_UA, AuthError, SourceError

if TYPE_CHECKING:
    from echoint.modules.base import Context


@dataclass
class SearchResult:
    title: str
    url: str
    snippet: str
    engine: str

    @property
    def text(self) -> str:
        return f"{self.title} {self.snippet} {self.url}"


def _clean(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).replace("\xa0", " ").strip()


def site_of(query: str) -> str | None:
    m = re.search(r"\bsite:([^\s)]+)", query)
    return m.group(1).lower() if m else None


def matches_site(url: str, site: str) -> bool:
    try:
        parts = urlsplit(url if "://" in url else "https://" + url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    site_host, _, site_path = site.partition("/")
    if not (host == site_host or host.endswith("." + site_host)):
        return False
    return not site_path or parts.path.lower().lstrip("/").startswith(site_path)


class Provider:
    name = ""
    key_names: tuple[str, ...] = ()
    scraper = False

    def available(self, ctx: "Context") -> bool:
        return all(ctx.config.has(k) for k in self.key_names)

    async def search(self, ctx: "Context", query: str, count: int) -> list[SearchResult]:  # pragma: no cover
        raise NotImplementedError


class Brave(Provider):
    name = "brave"
    key_names = ("brave",)

    async def search(self, ctx, query, count):
        data = await ctx.http.get_json(
            "https://api.search.brave.com/res/v1/web/search", params={"q": query, "count": min(count, 20)},
            headers={"X-Subscription-Token": ctx.config.key("brave") or "", "Accept": "application/json"},
        )
        return [SearchResult(_clean(r.get("title", "")), r.get("url", ""), _clean(r.get("description", "")), self.name)
                for r in ((data or {}).get("web") or {}).get("results", [])]


class GoogleCSE(Provider):
    name = "google"
    key_names = ("google_cse", "google_cse_cx")

    async def search(self, ctx, query, count):
        data = await ctx.http.get_json(
            "https://www.googleapis.com/customsearch/v1",
            params={"key": ctx.config.key("google_cse"), "cx": ctx.config.key("google_cse_cx"), "q": query,
                    "num": min(count, 10)},
        )
        return [SearchResult(_clean(i.get("title", "")), i.get("link", ""), _clean(i.get("snippet", "")), self.name)
                for i in (data or {}).get("items", [])]


class SerpApi(Provider):
    name = "serpapi"
    key_names = ("serpapi",)

    async def search(self, ctx, query, count):
        data = await ctx.http.get_json(
            "https://serpapi.com/search.json",
            params={"engine": "google", "q": query, "num": min(count, 20), "api_key": ctx.config.key("serpapi")},
        )
        return [SearchResult(_clean(r.get("title", "")), r.get("link", ""), _clean(r.get("snippet", "")), self.name)
                for r in (data or {}).get("organic_results", [])]


def _strip_site(query: str) -> tuple[str, list[str]]:
    """Providers without a ``site:`` operator take domains as a filter instead."""
    sites = re.findall(r"\bsite:([^\s)]+)", query)
    rest = re.sub(r"\s*\bsite:[^\s)]+", "", query).strip()
    return rest, [s.split("/", 1)[0] for s in sites]


class Serper(Provider):
    """Google results via serper.dev: 2,500 free queries at signup, then about $1 per 1,000."""

    name = "serper"
    key_names = ("serper",)

    async def search(self, ctx, query, count):
        resp = await ctx.http.post("https://google.serper.dev/search", json={"q": query, "num": min(count, 100)},
                                   headers={"X-API-KEY": ctx.config.key("serper") or "", "Content-Type": "application/json"})
        data = ctx.http.check(resp).json()
        return [SearchResult(_clean(r.get("title", "")), r.get("link", ""), _clean(r.get("snippet", "")), self.name)
                for r in (data or {}).get("organic", [])]


class Exa(Provider):
    """Exa neural/keyword search. ``site:`` becomes an includeDomains filter."""

    name = "exa"
    key_names = ("exa",)

    async def search(self, ctx, query, count):
        text, domains = _strip_site(query)
        body = {"query": text, "numResults": min(count, 25), "type": "auto",
                "contents": {"text": {"maxCharacters": 300}}}
        if domains:
            body["includeDomains"] = domains
        resp = await ctx.http.post("https://api.exa.ai/search", json=body,
                                   headers={"x-api-key": ctx.config.key("exa") or "", "Content-Type": "application/json"})
        data = ctx.http.check(resp).json()
        return [SearchResult(_clean(r.get("title") or ""), r.get("url", ""), _clean(r.get("text") or "")[:300], self.name)
                for r in (data or {}).get("results", [])]


class Tavily(Provider):
    """Tavily search: 1,000 free credits a month. ``site:`` becomes an include_domains filter."""

    name = "tavily"
    key_names = ("tavily",)

    async def search(self, ctx, query, count):
        text, domains = _strip_site(query)
        body = {"query": text, "max_results": min(count, 20), "search_depth": "basic"}
        if domains:
            body["include_domains"] = domains
        resp = await ctx.http.post("https://api.tavily.com/search", json=body,
                                   headers={"Authorization": f"Bearer {ctx.config.key('tavily') or ''}",
                                            "Content-Type": "application/json"})
        data = ctx.http.check(resp).json()
        return [SearchResult(_clean(r.get("title", "")), r.get("url", ""), _clean(r.get("content", ""))[:300], self.name)
                for r in (data or {}).get("results", [])]


class SearXNG(Provider):
    """A SearXNG metasearch instance (self-hosted recommended): free, no key, aggregates many engines.

    Configure ``settings.searxng_url`` (e.g. "http://127.0.0.1:8888"); the instance must allow ``format=json``.
    """

    name = "searxng"

    def available(self, ctx: "Context") -> bool:
        return bool((ctx.config.settings.get("searxng_url") or "").strip())

    async def search(self, ctx, query, count):
        base = ctx.config.settings["searxng_url"].strip().rstrip("/")
        data = await ctx.http.get_json(f"{base}/search", params={"q": query, "format": "json"})
        return [SearchResult(_clean(r.get("title", "")), r.get("url", ""), _clean(r.get("content", "")), self.name)
                for r in (data or {}).get("results", [])[:count]]


def _bing_url(raw: str) -> str:
    raw = html.unescape(raw)
    if "bing.com/ck/a" in raw:
        u = parse_qs(urlsplit(raw).query).get("u", [""])[0]
        if u.startswith("a1"):
            try:
                return base64.urlsafe_b64decode(u[2:] + "=" * (-len(u[2:]) % 4)).decode("utf-8", "replace")
            except ValueError:
                return raw
    return raw


class BingScrape(Provider):
    name = "bing-scrape"
    scraper = True

    async def search(self, ctx, query, count):
        resp = await ctx.http.get("https://www.bing.com/search",
                                  params={"q": query, "count": min(count, 50), "setlang": "en-US", "cc": "US"},
                                  headers={"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"})
        ctx.http.check(resp)
        out = []
        for block in re.findall(r'<li class="b_algo".*?</li>', resp.text, re.S):
            m = re.search(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
            if not m:
                continue
            snip = re.search(r"<p[^>]*>(.*?)</p>", block, re.S)
            out.append(SearchResult(_clean(m.group(2)), _bing_url(m.group(1)), _clean(snip.group(1) if snip else ""),
                                    self.name))
        return out


class DuckDuckGoScrape(Provider):
    name = "duckduckgo-scrape"
    scraper = True

    async def search(self, ctx, query, count):
        resp = await ctx.http.get("https://html.duckduckgo.com/html/", params={"q": query},
                                  headers={"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"})
        if resp.status_code == 202 or "anomaly-modal" in resp.text:
            raise SourceError("duckduckgo: CAPTCHA served to scripted client")
        ctx.http.check(resp)
        out = []
        for m in re.finditer(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>(.*?)(?=<a[^>]+class="result__a"|$)',
                             resp.text, re.S):
            href = html.unescape(m.group(1))
            if "uddg=" in href:
                href = unquote(parse_qs(urlsplit(href).query).get("uddg", [href])[0])
            snip = re.search(r'class="result__snippet"[^>]*>(.*?)</a>', m.group(3), re.S)
            out.append(SearchResult(_clean(m.group(2)), href, _clean(snip.group(1) if snip else ""), self.name))
        return out


# order = preference; Google CSE last among the APIs because it is being shut down
PROVIDERS: list[Provider] = [Brave(), Serper(), SerpApi(), SearXNG(), Exa(), Tavily(), GoogleCSE(),
                             BingScrape(), DuckDuckGoScrape()]


def configured_providers(ctx: "Context", allow_scrape: bool) -> list[Provider]:
    return [p for p in PROVIDERS if (p.scraper and allow_scrape) or (not p.scraper and p.available(ctx))]


async def web_search(ctx: "Context", query: str, count: int = 20, *, allow_scrape: bool = False,
                     relevant=None) -> tuple[list[SearchResult], list[str]]:
    """Run *query* on the first provider that answers. Returns (results, problems).

    Results are filtered: a ``site:`` operator must match the result URL, and *relevant* (callable on the
    result) must accept it. This removes the junk scrapers receive.
    """
    problems: list[str] = []
    site = site_of(query)
    for provider in configured_providers(ctx, allow_scrape):
        try:
            results = await provider.search(ctx, query, count)
        except (SourceError, AuthError) as exc:
            problems.append(f"{provider.name}: {exc}")
            continue
        kept = [r for r in results if r.url.startswith("http")
                and (not site or matches_site(r.url, site)) and (relevant is None or relevant(r))]
        if results and not kept and provider.scraper:
            problems.append(f"{provider.name}: results were irrelevant (likely bot-poisoned) - discarded")
            continue
        if kept or not provider.scraper:
            return kept, problems
    return [], problems


def has_search(ctx: "Context", allow_scrape: bool) -> bool:
    return bool(configured_providers(ctx, allow_scrape))
