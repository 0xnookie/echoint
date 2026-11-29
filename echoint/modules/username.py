"""Username footprint: account presence across sites, GitHub deep-dive, Keybase identity proofs."""

from __future__ import annotations

import asyncio
import re
from typing import Any, AsyncIterator
from urllib.parse import quote

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register
from echoint.modules.sites import SITES, Site

U = (TargetType.USERNAME,)

FOUND, MISSING, UNKNOWN = "found", "missing", "unknown"


async def check_site(site: Site, username: str, ctx: Context) -> tuple[str, dict[str, Any], str]:
    """Return (state, extracted_details, reason)."""
    if site.pattern and not re.match(site.pattern, username):
        return MISSING, {}, "username not valid on this site"
    u = quote(username, safe="")
    probe = (site.probe or site.url).format(u=u)
    headers = dict(site.headers)
    if site.browser_ua:
        headers["User-Agent"] = BROWSER_UA
    try:
        if site.method == "POST":
            resp = await ctx.http.post(probe, json=site.body(username) if site.body else None, headers=headers,
                                       timeout=15, retries=1)
        else:
            resp = await ctx.http.get(probe, headers=headers, timeout=15, retries=1)
    except SourceError as exc:
        return UNKNOWN, {}, str(exc)
    status = resp.status_code
    if status in site.missing_status:
        return MISSING, {}, f"HTTP {status}"
    if status != 200:
        return UNKNOWN, {}, f"HTTP {status}"
    if site.check == "status":
        details = {}
        if site.extract:
            try:
                details = site.extract(resp.json())
            except (ValueError, KeyError, IndexError, TypeError):
                details = {}
        return FOUND, details, ""
    if site.check == "json":
        try:
            data = resp.json()
        except ValueError:
            return UNKNOWN, {}, "invalid JSON"
        if not site.marker(data):
            return MISSING, {}, "empty result"
        try:
            details = site.extract(data) if site.extract else {}
        except (KeyError, IndexError, TypeError):
            details = {}
        return FOUND, details, ""
    if site.check == "absent":
        return (MISSING, {}, "not-found marker") if site.marker in resp.text else (FOUND, {}, "")
    if site.check == "url":
        return (MISSING, {}, "redirected") if site.marker in str(resp.url) else (FOUND, {}, "")
    return UNKNOWN, {}, f"bad check type {site.check}"


@register
class Accounts(Module):
    name = "accounts"
    description = f"Account presence on {len(SITES)} sites (APIs and profile pages)"
    targets = U
    category = "accounts"
    timeout = 120

    async def run(self, username: str, ctx: Context) -> AsyncIterator[Finding]:
        sem = asyncio.Semaphore(12)

        async def one(site: Site):
            async with sem:
                return site, await check_site(site, username, ctx)

        unknown: list[str] = []
        for coro in asyncio.as_completed([one(s) for s in SITES]):
            site, (state, details, reason) = await coro
            if state == FOUND:
                yield self.F(Kind.ACCOUNT, site.url.format(u=quote(username, safe="")),
                             {"site": site.name, "category": site.category, "evidence": "live check", **details})
            elif state == UNKNOWN:
                unknown.append(f"{site.name} ({reason})")
        if unknown:
            self.note(f"{len(unknown)} inconclusive: " + ", ".join(sorted(unknown)))


@register
class GitHubUser(Module):
    name = "github-user"
    description = "GitHub profile, organisations, GPG/SSH keys and email addresses leaked in commits"
    targets = U
    category = "accounts"
    optional_key = "github"
    timeout = 150
    rate_limits = {"api.github.com": 0.5}

    def _headers(self, ctx: Context) -> dict[str, str]:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if key := self.key(ctx):
            h["Authorization"] = f"Bearer {key}"
        return h

    async def run(self, username: str, ctx: Context) -> AsyncIterator[Finding]:
        h = self._headers(ctx)
        api = "https://api.github.com"
        resp = await ctx.http.get(f"{api}/users/{quote(username)}", headers=h)
        if resp.status_code == 404:
            return
        if resp.status_code == 403 and "rate limit" in resp.text.lower():
            raise SourceError("github: API rate limit reached - add a 'github' token")
        ctx.http.check(resp)
        u = resp.json()
        login = u.get("login", username)
        profile = {k: u.get(k) for k in ("name", "company", "blog", "location", "email", "bio", "twitter_username",
                                          "public_repos", "public_gists", "followers", "following", "hireable")
                   if u.get(k) not in (None, "")}
        profile["created"] = (u.get("created_at") or "")[:10]
        profile["updated"] = (u.get("updated_at") or "")[:10]
        profile["type"] = u.get("type")
        profile["avatar"] = u.get("avatar_url")
        yield self.F(Kind.PROFILE, f"https://github.com/{login}", {"site": "GitHub", **profile})
        if u.get("name"):
            yield self.F(Kind.PERSON, u["name"], {"context": "GitHub profile name"})
        if u.get("email"):
            yield self.F(Kind.EMAIL, u["email"], {"context": "GitHub public profile email"})
        if u.get("twitter_username"):
            yield self.F(Kind.ACCOUNT, f"https://x.com/{u['twitter_username']}",
                         {"site": "Twitter / X", "evidence": "linked from GitHub profile"})
        if u.get("blog"):
            blog = u["blog"] if u["blog"].startswith("http") else f"https://{u['blog']}"
            yield self.F(Kind.SOCIAL, blog, {"site": "website", "found_on": "GitHub profile"})

        orgs = await ctx.http.get_json(f"{api}/users/{login}/orgs", headers=h, none_on=(404, 403)) or []
        for org in orgs:
            yield self.F(Kind.INFO, f"Member of GitHub organisation: {org.get('login')}",
                         {"url": f"https://github.com/{org.get('login')}"})

        gpg = await ctx.http.get_json(f"{api}/users/{login}/gpg_keys", headers=h, none_on=(404, 403)) or []
        for key in gpg:
            emails = [e.get("email") for e in key.get("emails", []) if e.get("email")]
            yield self.F(Kind.KEY, key.get("key_id") or "gpg", {"site": "GitHub", "emails": emails,
                                                                "created": (key.get("created_at") or "")[:10]})
            for e in emails:
                yield self.F(Kind.EMAIL, e, {"context": "GitHub GPG key"})
        ssh = await ctx.http.get_text(f"https://github.com/{login}.keys", none_on=(404,), retries=0) or ""
        if ssh.strip():
            yield self.F(Kind.KEY, f"{len(ssh.strip().splitlines())} SSH public key(s) on GitHub",
                         {"url": f"https://github.com/{login}.keys"})

        # Commit emails: public events first, then the user's most recently pushed repositories.
        emails: dict[str, dict] = {}
        events = await ctx.http.get_json(f"{api}/users/{login}/events/public", params={"per_page": 100},
                                         headers=h, none_on=(404, 403)) or []
        for ev in events:
            for c in (ev.get("payload") or {}).get("commits", []) or []:
                a = c.get("author") or {}
                if a.get("email"):
                    emails.setdefault(a["email"].lower(), {"name": a.get("name"), "repo": (ev.get("repo") or {}).get("name")})
        if not emails:
            repos = await ctx.http.get_json(f"{api}/users/{login}/repos",
                                            params={"sort": "pushed", "per_page": 10, "type": "owner"},
                                            headers=h, none_on=(404, 403)) or []
            for repo in [r for r in repos if not r.get("fork")][:5]:
                commits = await ctx.http.get_json(f"{api}/repos/{repo['full_name']}/commits",
                                                  params={"author": login, "per_page": 30}, headers=h,
                                                  none_on=(404, 409, 403)) or []
                for c in commits:
                    a = (c.get("commit") or {}).get("author") or {}
                    if a.get("email"):
                        emails.setdefault(a["email"].lower(), {"name": a.get("name"), "repo": repo["full_name"]})
        for email, info in emails.items():
            noreply = email.endswith("users.noreply.github.com") or email.startswith("noreply@")
            if noreply:
                continue
            yield self.F(Kind.EMAIL, email, {"context": f"git commit in {info.get('repo')}", "commit_name": info.get("name")},
                         severity="low")
            if info.get("name"):
                yield self.F(Kind.PERSON, info["name"], {"context": "git commit author name"})


@register
class Keybase(Module):
    name = "keybase"
    description = "Keybase profile and cryptographically verified identity proofs"
    targets = U
    category = "accounts"

    async def run(self, username: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(
            "https://keybase.io/_/api/1.0/user/lookup.json",
            params={"usernames": username,
                    "fields": "basics,profile,pictures,proofs_summary,cryptocurrency_addresses"},
        )
        them = ((data or {}).get("them") or [None])[0]
        if not them:
            return
        profile = them.get("profile") or {}
        picture = ((them.get("pictures") or {}).get("primary") or {}).get("url")
        yield self.F(Kind.PROFILE, f"https://keybase.io/{username}", {
            "site": "Keybase", "name": profile.get("full_name"), "location": profile.get("location"),
            "bio": profile.get("bio"), "avatar": picture,
        })
        if profile.get("full_name"):
            yield self.F(Kind.PERSON, profile["full_name"], {"context": "Keybase profile"})
        for proof in ((them.get("proofs_summary") or {}).get("all") or []):
            url = proof.get("service_url") or proof.get("proof_url")
            if not url:
                continue
            kind = Kind.SOCIAL if proof.get("proof_type") in ("dns", "generic_web_site") else Kind.ACCOUNT
            yield self.F(kind, url, {"site": proof.get("proof_type"), "username": proof.get("nametag"),
                                     "verified": True, "evidence": "Keybase cryptographic proof"})
        coins = them.get("cryptocurrency_addresses") or {}
        for coin, addrs in coins.items():
            for a in addrs:
                yield self.F(Kind.INFO, f"{coin} address: {a.get('address')}", {"source_detail": "Keybase"})
