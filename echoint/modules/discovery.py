"""Find a person's email addresses and handles from the name alone (no search engine, no hints needed).

- PGP keyservers: public keys carry user IDs "Name <email>"; a name search lists them
- Git history: commit authors are recorded with name *and* email; GitHub's commit search finds them by name

Both are self-published identifiers. Namesakes are common, so confidence depends on hints: an address at the
employer's domain is high, a single unambiguous match is medium, many different people with the name is low.
"""

from __future__ import annotations

import re
from typing import AsyncIterator
from urllib.parse import unquote

from echoint.core.http import SourceError
from echoint.core.models import Finding, Kind, Relation
from echoint.core.names import name_matches
from echoint.modules.base import Context, register
from echoint.modules.person import _PersonModule, _person

NOREPLY = ("noreply", "no-reply", "users.noreply.github.com", "localhost", "(none)", "example.com")
_UID_EMAIL = re.compile(r"<([^<>\s@]+@[^<>\s@]+\.[^<>\s@]+)>")


def _employer_domains(ctx: Context) -> set[str]:
    out = set()
    h = ctx.options.person
    if h.domain:
        out.add(h.domain.lower().removeprefix("www."))
    for e in h.emails:
        out.add(e.rpartition("@")[2].lower())
    return out


def _grade(email: str, ctx: Context, people: int) -> str:
    domain = email.rpartition("@")[2].lower()
    if any(domain == d or domain.endswith("." + d) for d in _employer_domains(ctx)):
        return "high"
    return "medium" if people <= 1 else "low"


@register
class PersonPGP(_PersonModule):
    name = "person-pgp"
    description = "PGP keyserver search by name: email addresses in the person's public key user IDs"
    rate_limits = {"keyserver.ubuntu.com": 1.0}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        try:
            resp = await ctx.http.get("https://keyserver.ubuntu.com/pks/lookup",
                                      params={"op": "index", "options": "mr", "search": target}, timeout=30, retries=1)
        except SourceError as exc:
            self.note(f"keyserver: {exc}")
            return
        if resp.status_code == 500:
            self.note("keyserver: too many keys match this name to list - too common to use")
            return
        if resp.status_code != 200:
            return
        keys: dict[str, set[str]] = {}
        current = ""
        for line in resp.text.splitlines():
            parts = line.split(":")
            if parts[0] == "pub" and len(parts) > 1:
                current = parts[1]
            elif parts[0] == "uid" and len(parts) > 1 and current:
                uid = unquote(parts[1])
                m = _UID_EMAIL.search(uid)
                if m and name_matches(uid.split("<", 1)[0], first, last):
                    email = m.group(1).lower()
                    if not any(n in email for n in NOREPLY):
                        keys.setdefault(current, set()).add(email)
        emails = {e for v in keys.values() for e in v}
        for email in sorted(emails):
            conf = _grade(email, ctx, len(keys))
            yield self.F(Kind.EMAIL, email, {"confidence": conf, "context": "PGP key user ID with this name",
                                             "keys": [k for k, v in keys.items() if email in v][:3]})
            yield self.R(_person(target), "has_email", ("email", email), conf,
                         "user ID of a public PGP key carrying the name")
        if len(keys) > 1:
            self.note(f"{len(keys)} different PGP keys carry this name - possible namesakes")


@register
class PersonCommits(_PersonModule):
    name = "person-commits"
    description = "Git commit authors with this name on GitHub: email addresses and GitHub accounts"
    optional_key = "github"
    rate_limits = {"api.github.com": 2.5}

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        first, last = self.names(target)
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if key := self.key(ctx):
            headers["Authorization"] = f"Bearer {key}"
        data = await ctx.http.get_json("https://api.github.com/search/commits",
                                       params={"q": f'author-name:"{target}"', "per_page": 50, "sort": "author-date"},
                                       headers=headers)
        found: dict[str, dict] = {}
        for item in (data or {}).get("items", []):
            author = (item.get("commit") or {}).get("author") or {}
            if not name_matches(author.get("name") or "", first, last):
                continue
            email = (author.get("email") or "").lower()
            if "@" not in email or any(n in email for n in NOREPLY):
                continue
            e = found.setdefault(email, {"repos": set(), "dates": [], "logins": set()})
            e["repos"].add((item.get("repository") or {}).get("full_name") or "")
            e["dates"].append((author.get("date") or "")[:10])
            if (item.get("author") or {}).get("login"):
                e["logins"].add(item["author"]["login"])
        logins = {lg for e in found.values() for lg in e["logins"]}
        people = max(len(logins), 1) if logins else len(found)
        for email, e in found.items():
            dates = sorted(d for d in e["dates"] if d)
            conf = _grade(email, ctx, people)
            yield self.F(Kind.EMAIL, email, {
                "confidence": conf, "context": "git commit author email",
                "repos": sorted(r for r in e["repos"] if r)[:5], "first_seen": dates[0] if dates else "",
                "last_seen": dates[-1] if dates else ""})
            yield self.R(_person(target), "has_email", ("email", email), conf,
                         f"author email of {len(e['dates'])} commit(s) in {', '.join(sorted(e['repos']))[:120]}")
            for login in sorted(e["logins"]):
                url = f"https://github.com/{login.lower()}"
                for x in self.account(target, "GitHub", url, conf, "author of commits under this name", username=login):
                    yield x
                yield self.R(("email", email), "same_as", ("account", url), "high", "GitHub links the commits to this account")
        if people > 1:
            self.note(f"commits under this name come from {people} different accounts - possible namesakes")
