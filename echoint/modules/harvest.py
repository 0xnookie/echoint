"""Email / name harvesting and website reconnaissance."""

from __future__ import annotations

import asyncio
import re
from collections import deque
from typing import AsyncIterator
from urllib.parse import unquote, urlsplit

from echoint.core.extract import (
    classify_url,
    clean_host,
    extract_emails,
    extract_hosts,
    extract_links,
    is_subdomain,
)
from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register

D = (TargetType.DOMAIN,)


def parse_keyserver_index(text: str) -> list[dict]:
    """Parse HKP machine-readable index output into [{fingerprint, created, uids}]."""
    keys: list[dict] = []
    for line in text.splitlines():
        parts = line.split(":")
        if parts[0] == "pub" and len(parts) > 1:
            created = parts[4] if len(parts) > 4 else ""
            keys.append({"fingerprint": parts[1], "created": created, "uids": []})
        elif parts[0] == "uid" and len(parts) > 1 and keys:
            keys[-1]["uids"].append(unquote(parts[1]))
    return keys


JUNK_NAMES = {"noname", "no name", "none", "unknown", "test", "user", "anonymous", "name", "-"}

UID_RE = re.compile(r"^(?P<name>[^<(]*?)\s*(?:\((?P<comment>[^)]*)\))?\s*<(?P<email>[^>]+)>")


def split_uid(uid: str) -> tuple[str, str]:
    m = UID_RE.match(uid.strip())
    if not m:
        return uid.strip(), ""
    return m.group("name").strip(), m.group("email").strip().lower()


@register
class PgpKeyserver(Module):
    name = "pgp"
    description = "PGP keyserver search (keyserver.ubuntu.com) for addresses at the domain"
    targets = D
    category = "people"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        text = await ctx.http.get_text(
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"search": domain, "op": "index", "options": "mr"},
            timeout=45,
        )
        for key in parse_keyserver_index(text or ""):
            for uid in key["uids"]:
                name, email = split_uid(uid)
                if name.lower() in JUNK_NAMES:
                    name = ""
                if email and is_subdomain(email.rpartition("@")[2], domain):
                    yield self.F(Kind.EMAIL, email, {"name": name, "context": "PGP key", "pgp": key["fingerprint"]})
                    if name and len(name) > 2:
                        yield self.F(Kind.PERSON, name, {"emails": [email], "context": "PGP key uid"})


class _SearchEngine(Module):
    """Base for HTML search-engine scraping. Opt-in (-s bing,duckduckgo): engines serve CAPTCHAs or
    deliberately irrelevant results to scripts; extraction is restricted to the target domain."""

    category = "people"
    targets = D
    default = False
    url = ""
    queries = ['"@{d}"', "site:{d} -www.{d}", '"{d}" email contact', "site:*.{d}"]

    def params(self, query: str) -> dict:
        return {"q": query}

    def blocked(self, status: int, text: str) -> bool:
        return False

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        seen: set[str] = set()
        blocked = 0
        for q in self.queries:
            query = q.format(d=domain)
            resp = await ctx.http.get(self.url, params=self.params(query),
                                      headers={"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.8"})
            if self.blocked(resp.status_code, resp.text):
                blocked += 1
                continue
            ctx.http.check(resp)
            text = resp.text
            for email in extract_emails(text, domain):
                if email not in seen:
                    seen.add(email)
                    yield self.F(Kind.EMAIL, email, {"context": f"search: {query}"})
            for host in extract_hosts(text, domain):
                if host not in seen:
                    seen.add(host)
                    yield self.F(Kind.SUBDOMAIN, host)
        if blocked:
            if blocked == len(self.queries):
                raise SourceError(f"{self.name}: search engine served a CAPTCHA / block page")
            self.note(f"{blocked}/{len(self.queries)} queries were blocked")


@register
class DuckDuckGo(_SearchEngine):
    name = "duckduckgo"
    description = "DuckDuckGo search results (emails, subdomains)"
    url = "https://html.duckduckgo.com/html/"
    rate_limits = {"html.duckduckgo.com": 2.5}

    def blocked(self, status: int, text: str) -> bool:
        return status == 202 or "anomaly-modal" in text or "challenge-form" in text


@register
class Bing(_SearchEngine):
    name = "bing"
    description = "Bing search results (emails, subdomains)"
    url = "https://www.bing.com/search"
    rate_limits = {"www.bing.com": 2.0}

    def params(self, query: str) -> dict:
        return {"q": query, "count": "50", "setlang": "en"}

    def blocked(self, status: int, text: str) -> bool:
        return status in (403, 429) or "/challenge" in text[:5000] and "b_results" not in text


@register
class WebSearch(Module):
    name = "web-search"
    description = "Search-API dorks (Brave/Google/SerpAPI): emails, subdomains, exposed documents, people at the org"
    targets = D
    category = "people"

    def available(self, ctx: Context) -> tuple[bool, str]:
        from echoint.core.search import has_search

        if not has_search(ctx, ctx.options.scrape_search):
            return False, "no search API key (brave / serpapi / google_cse) - or add --scrape-search"
        return super().available(ctx)

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        from echoint.core.search import web_search
        from echoint.modules.person import classify_profile

        queries = [f'"@{domain}"', f"site:{domain} -www.{domain}", f"site:{domain} filetype:pdf",
                   f"site:{domain} (filetype:xls OR filetype:xlsx OR filetype:doc OR filetype:docx)",
                   f'"{domain}" site:linkedin.com/in', f'"{domain}" site:github.com']
        seen: set[tuple[str, str]] = set()
        problems: list[str] = []
        for q in queries:
            results, probs = await web_search(ctx, q, 20, allow_scrape=ctx.options.scrape_search)
            problems += probs
            for r in results:
                for email in extract_emails(r.text, domain):
                    if ("e", email) not in seen:
                        seen.add(("e", email))
                        yield self.F(Kind.EMAIL, email, {"context": f"web search: {q}"})
                for host in extract_hosts(r.text, domain):
                    if ("h", host) not in seen:
                        seen.add(("h", host))
                        yield self.F(Kind.SUBDOMAIN, host)
                cls = classify_url(r.url)
                if cls and cls[0] in ("document", "sensitive-file", "secret-in-url") and ("u", r.url) not in seen:
                    seen.add(("u", r.url))
                    yield self.F(Kind.URL, r.url, {"category": cls[0], "title": r.title}, severity=cls[1])
                prof = classify_profile(r.url)
                if prof and prof[0] == "LinkedIn" and ("p", prof[2]) not in seen:
                    seen.add(("p", prof[2]))
                    name = re.split(r"\s+[-–—|]\s+", r.title)[0].strip()
                    yield self.F(Kind.PERSON, name, {"context": "LinkedIn profile mentioning the domain",
                                                     "profile": prof[2], "title": r.title})
        if problems:
            self.note("; ".join(sorted(set(problems)))[:300])


@register
class Hunter(Module):
    name = "hunter"
    description = "Hunter.io domain search (emails, names, positions, email pattern)"
    targets = D
    category = "people"
    requires_key = "hunter"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(
            "https://api.hunter.io/v2/domain-search",
            params={"domain": domain, "api_key": self.key(ctx), "limit": 100},
        )
        body = (data or {}).get("data") or {}
        if body.get("pattern"):
            yield self.F(Kind.INFO, f"Email pattern: {body['pattern']}@{domain}",
                         {"organization": body.get("organization"), "pattern": body["pattern"]})
        for e in body.get("emails", []):
            name = " ".join(x for x in (e.get("first_name"), e.get("last_name")) if x)
            # phone numbers are left out (data minimisation); Hunter's own provenance is kept
            details = {k: e.get(k) for k in ("type", "confidence", "position", "department", "seniority",
                                              "linkedin", "twitter") if e.get(k)}
            sources = e.get("sources") or []
            details["source_count"] = len(sources)
            seen = sorted(s.get("last_seen_on") or "" for s in sources if s.get("last_seen_on"))
            if seen:
                details["last_seen"] = seen[-1]
                details["first_seen"] = min(s.get("extracted_on") or seen[0] for s in sources)
            details["still_on_page"] = any(s.get("still_on_page") for s in sources)
            details["evidence_urls"] = [s.get("uri") for s in sources if s.get("uri")][:5]
            if name:
                details["name"] = name
            yield self.F(Kind.EMAIL, e["value"], details)
            if name:
                yield self.F(Kind.PERSON, name, {"emails": [e["value"].lower()], "position": e.get("position") or ""})
        for link in ("twitter", "facebook", "linkedin", "instagram", "youtube"):
            if body.get(link):
                yield self.F(Kind.SOCIAL, str(body[link]), {"site": link})


SECRETISH = re.compile(r"(?i)(passw(or)?d|secret|api[_-]?key|token|bearer|private[_-]?key|aws_access|smtp_pass)")


@register
class GitHubCode(Module):
    name = "github-code"
    description = "GitHub code search for the domain (leaked configs, emails, hostnames)"
    targets = D
    category = "code"
    requires_key = "github"
    rate_limits = {"api.github.com": 2.0}

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        headers = {
            "Authorization": f"Bearer {self.key(ctx)}",
            "Accept": "application/vnd.github.text-match+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data = await ctx.http.get_json(
            "https://api.github.com/search/code", params={"q": f'"{domain}"', "per_page": 100}, headers=headers,
        )
        items = (data or {}).get("items", [])[: ctx.options.limit]
        for item in items:
            fragments = " ".join(m.get("fragment", "") for m in item.get("text_matches", []))
            repo = (item.get("repository") or {}).get("full_name", "")
            secretish = bool(SECRETISH.search(fragments))
            yield self.F(Kind.CODE, item.get("html_url", ""), {
                "repo": repo, "path": item.get("path"),
                "possible_secret": secretish,
                "snippet": fragments[:300],
            }, severity="medium" if secretish else "low")
            for email in extract_emails(fragments, domain):
                yield self.F(Kind.EMAIL, email, {"context": f"GitHub {repo}"})
            for host in extract_hosts(fragments, domain):
                yield self.F(Kind.SUBDOMAIN, host)
        if data and data.get("total_count", 0) > len(items):
            self.note(f"{data['total_count']} code results on GitHub; showing {len(items)}")


# --- website crawler --------------------------------------------------------------------

SOCIAL_PATTERNS = {
    "Twitter / X": r"https?://(?:www\.)?(?:twitter|x)\.com/(?!share|intent|home|search|hashtag|i/|privacy|tos)[A-Za-z0-9_]{1,15}",
    "LinkedIn": r"https?://(?:[a-z]{2,3}\.)?linkedin\.com/(?:company|in|school|showcase)/[A-Za-z0-9_\-%.]+",
    "Facebook": r"https?://(?:www\.|m\.)?facebook\.com/(?!sharer|share|dialog|plugins|tr[/?]|policies|privacy)[A-Za-z0-9.\-]{2,}",
    "Instagram": r"https?://(?:www\.)?instagram\.com/(?!p/|explore|accounts|reel)[A-Za-z0-9_.]{2,}",
    "YouTube": r"https?://(?:www\.)?youtube\.com/(?:@|c/|channel/|user/)[A-Za-z0-9_\-.]+",
    "GitHub": r"https?://(?:www\.)?github\.com/(?!features|about|pricing|login|sponsors|site|security|marketplace)[A-Za-z0-9\-]{2,}",
    "TikTok": r"https?://(?:www\.)?tiktok\.com/@[A-Za-z0-9_.]+",
    "Telegram": r"https?://(?:t\.me|telegram\.me)/(?!share)[A-Za-z0-9_]{4,}",
    "Discord": r"https?://(?:discord\.gg|discord\.com/invite)/[A-Za-z0-9\-]+",
    "Xing": r"https?://(?:www\.)?xing\.com/(?:pages|profile|companies)/[A-Za-z0-9_\-]+",
    "Bluesky": r"https?://bsky\.app/profile/[A-Za-z0-9.\-]+",
    "Threads": r"https?://(?:www\.)?threads\.net/@[A-Za-z0-9_.]+",
    "Reddit": r"https?://(?:www\.)?reddit\.com/(?:r|user|u)/[A-Za-z0-9_\-]+",
    "Mastodon": r"https?://(?:mastodon\.social|fosstodon\.org|infosec\.exchange|mstdn\.social|hachyderm\.io)/@[A-Za-z0-9_]+",
    "Pinterest": r"https?://(?:[a-z]{2,3}\.)?pinterest\.[a-z.]{2,6}/(?!pin/)[A-Za-z0-9_]{3,}",
}
SOCIAL_RES = {k: re.compile(v) for k, v in SOCIAL_PATTERNS.items()}

TRACKER_PATTERNS = {
    "Google Analytics (UA)": r"\bUA-\d{4,10}-\d{1,4}\b",
    "Google Analytics 4": r"\bG-[A-Z0-9]{8,12}\b",
    "Google Tag Manager": r"\bGTM-[A-Z0-9]{4,9}\b",
    "Google AdSense": r"\b(?:ca-)?pub-\d{16}\b",
    "Meta Pixel": r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]",
    "Hotjar": r"hjid\s*[:=]\s*(\d{5,10})",
}
TRACKER_RES = {k: re.compile(v) for k, v in TRACKER_PATTERNS.items()}

HTML_TECH = [
    (r"/wp-content/|/wp-includes/", "WordPress"), (r"cdn\.shopify\.com|Shopify\.theme", "Shopify"),
    (r"/_next/static/", "Next.js"), (r"__NUXT__|/_nuxt/", "Nuxt"), (r"Drupal\.settings|/sites/default/files/", "Drupal"),
    (r"/media/jui/|Joomla!", "Joomla"), (r"static1\.squarespace\.com", "Squarespace"), (r"static\.wixstatic\.com", "Wix"),
    (r"js\.hs-scripts\.com|js\.hsforms\.net", "HubSpot"), (r"widget\.intercom\.io", "Intercom"),
    (r"static\.hotjar\.com", "Hotjar"), (r"matomo\.js|piwik\.js", "Matomo"), (r"google\.com/recaptcha", "reCAPTCHA"),
    (r"hcaptcha\.com", "hCaptcha"), (r"consent\.cookiebot\.com", "Cookiebot"), (r"cdn\.cookielaw\.org|onetrust", "OneTrust"),
    (r"js\.stripe\.com", "Stripe"), (r"static\.zdassets\.com", "Zendesk"), (r"___gatsby", "Gatsby"),
    (r"cdn\.jsdelivr\.net", "jsDelivr CDN"), (r"unpkg\.com", "unpkg CDN"), (r"cloudflareinsights\.com", "Cloudflare Web Analytics"),
    (r"plausible\.io/js", "Plausible"), (r"cdn\.segment\.com", "Segment"), (r"js\.sentry-cdn\.com|browser\.sentry-cdn", "Sentry"),
    (r"webflow\.(?:js|com)", "Webflow"), (r"ghost-(?:sdk|portal)|content=\"Ghost", "Ghost"), (r"typo3", "TYPO3"),
    (r"magento|Mage\.Cookies", "Magento"), (r"woocommerce", "WooCommerce"), (r"elementor", "Elementor"),
]
HTML_TECH_RES = [(re.compile(p, re.I), label) for p, label in HTML_TECH]
JQUERY_RE = re.compile(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I)
GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)

HEADER_TECH = [
    ("x-vercel-id", "Vercel"), ("x-nf-request-id", "Netlify"), ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-azure-ref", "Azure Front Door"), ("x-github-request-id", "GitHub Pages"), ("cf-ray", "Cloudflare"),
    ("x-akamai-transformed", "Akamai"), ("x-sucuri-id", "Sucuri WAF"), ("x-shopify-stage", "Shopify"),
    ("x-wix-request-id", "Wix"), ("x-drupal-cache", "Drupal"), ("x-goog-generation", "Google Cloud Storage"),
    ("x-amz-request-id", "Amazon S3"), ("fly-request-id", "Fly.io"), ("x-render-origin-server", "Render"),
]
SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy"]
VERSION_RE = re.compile(r"\d+\.\d+")


@register
class Crawler(Module):
    name = "crawler"
    description = "Crawl the website: emails, links, social profiles, trackers, tech stack, headers"
    targets = D
    category = "website"
    active = True
    timeout = 180

    async def _fetch(self, ctx: Context, url: str):
        try:
            resp = await ctx.http.get(url, headers={"User-Agent": BROWSER_UA}, timeout=15, retries=0)
        except SourceError:
            return None
        return resp

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        home = None
        for base in (f"https://{domain}/", f"https://www.{domain}/", f"http://{domain}/"):
            home = await self._fetch(ctx, base)
            if home is not None and home.status_code < 500:
                break
            home = None
        if home is None:
            raise SourceError(f"crawler: {domain} is not reachable over HTTP(S)")

        final = home.url
        seen_values: set[tuple[str, str]] = set()

        def emit(kind: str, value: str, data: dict | None = None, severity: str = "info") -> Finding | None:
            if (kind, value) in seen_values:
                return None
            seen_values.add((kind, value))
            return self.F(kind, value, data or {}, severity=severity)

        # Transport / header posture of the landing page
        if final.scheme == "http":
            if f := emit(Kind.ISSUE, f"{final.host} is served without HTTPS", {"category": "web", "url": str(final)},
                         "medium"):
                yield f
        headers = {k.lower(): v for k, v in home.headers.items()}
        missing = [h for h in SECURITY_HEADERS if h not in headers]
        if missing and final.scheme == "https":
            sev = "low" if {"strict-transport-security", "content-security-policy"} & set(missing) else "info"
            if f := emit(Kind.ISSUE, f"Missing security headers on {final.host}",
                         {"category": "web", "missing": missing, "url": str(final)}, sev):
                yield f
        for header in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via"):
            if value := headers.get(header):
                if f := emit(Kind.TECH, value, {"category": "web-server", "evidence": f"{header} header"}):
                    yield f
                if header != "via" and VERSION_RE.search(value):
                    if f := emit(Kind.ISSUE, f"Version disclosed in {header}: {value}",
                                 {"category": "web", "url": str(final)}, "low"):
                        yield f
        for header, label in HEADER_TECH:
            if header in headers:
                if f := emit(Kind.TECH, label, {"category": "hosting", "evidence": f"{header} header"}):
                    yield f

        # Well-known files
        origin = f"{final.scheme}://{final.host}"
        robots = await self._fetch(ctx, origin + "/robots.txt")
        queue: deque[str] = deque([str(final)])
        if robots is not None and robots.status_code == 200 and "text/html" not in robots.headers.get("content-type", ""):
            for line in robots.text.splitlines()[:500]:
                key, _, val = line.partition(":")
                val = val.strip()
                if key.strip().lower() == "disallow" and val and val != "/":
                    url = origin + val.replace("*", "")
                    cls = classify_url(url)
                    if f := emit(Kind.URL, url, {"category": "robots-disallow",
                                                 "severity_hint": cls[0] if cls else ""},
                                 cls[1] if cls and cls[1] != "high" else "info"):
                        yield f
                elif key.strip().lower() == "sitemap" and val:
                    queue.append(val if val.startswith("http") else origin + val)
        for path in ("/.well-known/security.txt", "/security.txt"):
            resp = await self._fetch(ctx, origin + path)
            if resp is not None and resp.status_code == 200 and "contact:" in resp.text.lower():
                contacts = [ln.split(":", 1)[1].strip() for ln in resp.text.splitlines()
                            if ln.lower().startswith("contact:")]
                if f := emit(Kind.INFO, f"security.txt published at {origin}{path}", {"contacts": contacts}):
                    yield f
                for email in extract_emails(resp.text):
                    if f := emit(Kind.EMAIL, email, {"context": "security.txt"}):
                        yield f
                break

        # Crawl pages (BFS, same site)
        visited: set[str] = set()
        pages = 0
        max_pages = ctx.options.crawl_pages
        while queue and pages < max_pages:
            url = queue.popleft().split("#", 1)[0]
            if url in visited:
                continue
            visited.add(url)
            resp = home if url == str(final) else await self._fetch(ctx, url)
            if resp is None or resp.status_code >= 400:
                continue
            ctype = resp.headers.get("content-type", "")
            if not any(t in ctype for t in ("html", "xml", "text/plain")):
                continue
            pages += 1
            body = resp.text[:3_000_000]
            for email in extract_emails(body):
                on_domain = is_subdomain(email.rpartition("@")[2], domain)
                if f := emit(Kind.EMAIL, email, {"context": f"website {urlsplit(url).path or '/'}",
                                                 "on_domain": on_domain}):
                    yield f
            for host in extract_hosts(body, domain):
                if f := emit(Kind.SUBDOMAIN, host):
                    yield f
            for site, rx in SOCIAL_RES.items():
                for m in rx.finditer(body):
                    link = m.group(0).rstrip("/.,;)\"'")
                    if f := emit(Kind.SOCIAL, link, {"site": site, "found_on": url}):
                        yield f
            for label, rx in TRACKER_RES.items():
                for m in rx.finditer(body):
                    ident = m.group(1) if m.groups() else m.group(0)
                    if f := emit(Kind.TECH, f"{label}: {ident}", {"category": "tracker", "pivot":
                                 "search this ID on publicwww / BuiltWith to find related sites"}):
                        yield f
            for rx, label in HTML_TECH_RES:
                if rx.search(body):
                    if f := emit(Kind.TECH, label, {"category": "web", "evidence": "page source"}):
                        yield f
            if m := GENERATOR_RE.search(body):
                if f := emit(Kind.TECH, m.group(1).strip(), {"category": "web", "evidence": "meta generator"}):
                    yield f
            if m := JQUERY_RE.search(body):
                if f := emit(Kind.TECH, f"jQuery {m.group(1)}", {"category": "javascript", "evidence": "script src"}):
                    yield f
            is_sitemap = "xml" in ctype or url.endswith(".xml")
            links = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body) if is_sitemap else extract_links(body, url)
            for link in links:
                try:
                    host = clean_host(urlsplit(link).hostname or "")
                except ValueError:
                    continue
                if not is_subdomain(host, domain):
                    continue
                cls = classify_url(link)
                if cls and cls[0] in ("sensitive-file", "secret-in-url", "document"):
                    if f := emit(Kind.URL, link, {"category": cls[0], "found_on": url}, cls[1]):
                        yield f
                    continue
                if link.startswith(("http://", "https://")) and link not in visited and len(queue) < 500:
                    if not re.search(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf|mp4|mp3|zip|pdf)(?:$|\?)",
                                     link, re.I):
                        queue.append(link)
            await asyncio.sleep(0)
        self.note(f"crawled {pages} page(s) from {origin}")
