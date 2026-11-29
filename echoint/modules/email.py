"""Email address intelligence: deliverability, Gravatar, PGP keys, GitHub commits, EmailRep."""

from __future__ import annotations

import hashlib
from typing import AsyncIterator
from urllib.parse import quote

from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register
from echoint.modules.dnsintel import MX_PROVIDERS, _match
from echoint.modules.harvest import parse_keyserver_index, split_uid

E = (TargetType.EMAIL,)

FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.de", "gmx.net",
    "gmx.com", "web.de", "t-online.de", "freenet.de", "posteo.de", "mailbox.org", "yandex.ru", "yandex.com",
    "mail.ru", "zoho.com", "tutanota.com", "tuta.io", "fastmail.com", "hey.com", "qq.com", "163.com", "126.com",
    "naver.com", "orange.fr", "free.fr", "libero.it", "seznam.cz", "wp.pl", "o2.pl", "rambler.ru", "bk.ru",
}
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "guerrillamail.info", "sharklasers.com", "10minutemail.com",
    "temp-mail.org", "tempmail.com", "throwawaymail.com", "yopmail.com", "trashmail.com", "getnada.com",
    "dispostable.com", "maildrop.cc", "mintemail.com", "mohmal.com", "fakeinbox.com", "tempr.email",
    "emailondeck.com", "mailnesia.com", "spamgourmet.com", "burnermail.io", "temp-mail.io", "mail.tm",
    "tmpmail.org", "minuteinbox.com", "inboxkitten.com", "1secmail.com", "dropmail.me", "trash-mail.com",
}
ROLE_LOCALS = {
    "admin", "administrator", "info", "contact", "support", "help", "sales", "marketing", "office", "hello",
    "team", "billing", "accounts", "hr", "jobs", "careers", "press", "media", "security", "abuse", "postmaster",
    "webmaster", "hostmaster", "noreply", "no-reply", "privacy", "legal", "service", "kontakt", "mail",
}


@register
class EmailIntel(Module):
    name = "email-intel"
    description = "Mail server and provider check, plus free/disposable/role-account detection"
    targets = E
    category = "email"

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        local, _, domain = email.partition("@")
        mx = await ctx.dns.query(domain, "MX")
        flags = {
            "free_provider": domain in FREE_PROVIDERS,
            "disposable": domain in DISPOSABLE,
            "role_account": local.split("+")[0] in ROLE_LOCALS,
            "plus_addressing": "+" in local,
            "mx_records": [m.split()[-1] for m in mx],
        }
        provider = None
        for m in mx:
            provider = provider or _match(m, MX_PROVIDERS)
        if provider:
            flags["mail_provider"] = provider
        if not mx:
            a = await ctx.dns.query(domain, "A")
            flags["deliverable_domain"] = bool(a)  # RFC 5321 implicit MX
            yield self.F(Kind.ISSUE, f"{domain} has no MX records", {
                "detail": "Mail cannot be delivered (or uses implicit A-record MX)." if not a else "Implicit MX via A record."
            }, severity="low" if a else "medium")
        else:
            flags["deliverable_domain"] = True
        yield self.F(Kind.INFO, f"Email domain {domain}: " + (
            "free webmail" if flags["free_provider"] else "disposable" if flags["disposable"] else "custom/organisational"
        ), flags)
        if flags["disposable"]:
            yield self.F(Kind.ISSUE, "Disposable email address", {"domain": domain}, severity="low")
        if not flags["free_provider"] and not flags["disposable"]:
            yield self.F(Kind.INFO, f"Organisation domain: {domain} (run `echoint domain {domain}` to map it)",
                         {"pivot": domain})
        base_local = local.split("+")[0]
        if not flags["role_account"] and len(base_local) >= 3:
            yield self.F(Kind.INFO, f"Possible username: {base_local}",
                         {"pivot": f"echoint username {base_local}"})


@register
class Gravatar(Module):
    name = "gravatar"
    description = "Gravatar public profile (name, location, bio, linked accounts)"
    targets = E
    category = "accounts"

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        digest = hashlib.md5(email.strip().lower().encode()).hexdigest()
        data = await ctx.http.get_json(f"https://gravatar.com/{digest}.json", none_on=(404, 400))
        entries = (data or {}).get("entry") or []
        if not entries:
            return
        p = entries[0]
        name = p.get("displayName") or ((p.get("name") or {}).get("formatted") if isinstance(p.get("name"), dict) else "")
        profile = {
            "display_name": name, "username": p.get("preferredUsername"), "location": p.get("currentLocation"),
            "about": (p.get("aboutMe") or "")[:400], "job_title": p.get("job_title"), "company": p.get("company"),
            "pronouns": p.get("pronouns"), "avatar": p.get("thumbnailUrl"),
            "urls": [u.get("value") for u in p.get("urls", []) if u.get("value")],
        }
        yield self.F(Kind.PROFILE, p.get("profileUrl") or f"https://gravatar.com/{digest}",
                     {"site": "Gravatar", **{k: v for k, v in profile.items() if v}})
        if name:
            yield self.F(Kind.PERSON, name, {"context": "Gravatar display name"})
        for acct in p.get("accounts", []):
            if acct.get("url"):
                yield self.F(Kind.ACCOUNT, acct["url"], {
                    "site": acct.get("name") or acct.get("shortname") or acct.get("domain"),
                    "username": acct.get("username") or acct.get("display"),
                    "verified": acct.get("verified") in (True, "true", "True"),
                    "evidence": "linked from Gravatar profile",
                })
        for e in p.get("emails", []):
            if e.get("value") and e["value"].lower() != email:
                yield self.F(Kind.EMAIL, e["value"], {"context": "listed on Gravatar profile"})


@register
class PgpEmail(Module):
    name = "pgp-email"
    description = "PGP keys for the address (keys.openpgp.org, keyserver.ubuntu.com) and linked identities"
    targets = E
    category = "people"

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        resp = await ctx.http.get(f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}", retries=1)
        if resp.status_code == 200:
            yield self.F(Kind.KEY, f"keys.openpgp.org key for {email}",
                         {"url": f"https://keys.openpgp.org/search?q={quote(email)}", "verified_address": True})
        text = await ctx.http.get_text("https://keyserver.ubuntu.com/pks/lookup",
                                       params={"search": email, "op": "index", "options": "mr", "exact": "on"},
                                       timeout=30)
        keys = parse_keyserver_index(text or "")
        if len(keys) > 20:
            self.note(f"{len(keys)} keys claim this address; showing 20 (shared/test addresses attract junk keys)")
        for key in keys[:20]:
            identities = [split_uid(u) for u in key["uids"]]
            yield self.F(Kind.KEY, key["fingerprint"], {
                "keyserver": "keyserver.ubuntu.com", "created": key["created"],
                "uids": key["uids"], "url": f"https://keyserver.ubuntu.com/pks/lookup?op=vindex&search=0x{key['fingerprint']}",
            })
            for name, other in identities:
                if name:
                    yield self.F(Kind.PERSON, name, {"context": f"PGP uid on key {key['fingerprint'][-16:]}"})
                if other and other != email:
                    yield self.F(Kind.EMAIL, other, {"context": f"same PGP key as {email}"})


@register
class GitHubEmail(Module):
    name = "github-email"
    description = "GitHub accounts and repositories linked to the address via commits"
    targets = E
    category = "accounts"
    optional_key = "github"
    rate_limits = {"api.github.com": 2.0}

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if key := self.key(ctx):
            headers["Authorization"] = f"Bearer {key}"
        if not key:
            ctx.http.set_rate("api.github.com", 6.5)  # unauthenticated search: 10/min
        commits = await ctx.http.get_json(
            "https://api.github.com/search/commits",
            params={"q": f"author-email:{email}", "per_page": 50, "sort": "author-date"},
            headers=headers,
        )
        logins: dict[str, dict] = {}
        repos: dict[str, dict] = {}
        names: set[str] = set()
        for item in (commits or {}).get("items", []):
            author = item.get("author") or {}
            commit = item.get("commit") or {}
            date = ((commit.get("author") or {}).get("date") or "")[:10]
            if author.get("login"):
                logins.setdefault(author["login"], {"first": date, "last": date})
                logins[author["login"]]["first"] = min(logins[author["login"]]["first"], date)
                logins[author["login"]]["last"] = max(logins[author["login"]]["last"], date)
            if n := (commit.get("author") or {}).get("name"):
                names.add(n)
            repo = (item.get("repository") or {}).get("full_name")
            if repo:
                repos.setdefault(repo, {"commits": 0, "last_commit": date})
                repos[repo]["commits"] += 1
        users = await ctx.http.get_json("https://api.github.com/search/users",
                                        params={"q": f"{email} in:email"}, headers=headers)
        for u in (users or {}).get("items", []):
            logins.setdefault(u["login"], {})["public_email"] = True
        for login, info in logins.items():
            yield self.F(Kind.ACCOUNT, f"https://github.com/{login}", {
                "site": "GitHub", "username": login, "evidence": "commit author email" if "first" in info
                else "public profile email", **{k: v for k, v in info.items() if v},
            })
        for n in names:
            yield self.F(Kind.PERSON, n, {"context": "git commit author name"})
        for repo, info in sorted(repos.items(), key=lambda kv: -kv[1]["commits"])[:25]:
            yield self.F(Kind.CODE, f"https://github.com/{repo}", {"repo": repo, **info, "context": "commits by this email"})
        total = (commits or {}).get("total_count", 0)
        if total:
            self.note(f"{total} commit(s) authored with this address")


@register
class EmailRep(Module):
    name = "emailrep"
    description = "EmailRep.io reputation, breach flags and detected profiles"
    targets = E
    category = "email"
    requires_key = "emailrep"

    async def run(self, email: str, ctx: Context) -> AsyncIterator[Finding]:
        data = await ctx.http.get_json(f"https://emailrep.io/{quote(email)}", headers={"Key": self.key(ctx) or ""})
        if not data:
            return
        d = data.get("details") or {}
        yield self.F(Kind.INFO, f"EmailRep reputation: {data.get('reputation', '?')}"
                     + (" (suspicious)" if data.get("suspicious") else ""), {
            "references": data.get("references"), "first_seen": d.get("first_seen"), "last_seen": d.get("last_seen"),
            "blacklisted": d.get("blacklisted"), "malicious_activity": d.get("malicious_activity"),
            "credentials_leaked": d.get("credentials_leaked"), "data_breach": d.get("data_breach"),
            "spam": d.get("spam"), "profiles": d.get("profiles", []),
        }, severity="medium" if data.get("suspicious") else "info")
        for site in d.get("profiles", []):
            yield self.F(Kind.ACCOUNT, f"{site} (per EmailRep)", {"site": site, "evidence": "EmailRep profile detection"})
