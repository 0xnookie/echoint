"""Username presence detectors.

Each site defines how to tell "account exists" from "no such account" without logging in.
``known`` is a username that exists on the site; ``echoint sites --verify`` uses it to detect
broken detectors (sites change their markup and APIs regularly).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from echoint.core.extract import strip_tags


def _ts(value: Any) -> str:
    try:
        v = float(value)
        if v > 1e11:  # milliseconds
            v /= 1000
        return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return str(value)[:10] if value else ""


def pick(**paths: str) -> Callable[[Any], dict]:
    """Build an extractor: pick(name="profile.name") -> {"name": data["profile"]["name"]}."""

    def extract(data: Any) -> dict:
        out = {}
        for label, path in paths.items():
            cur = data
            for part in path.split("."):
                if isinstance(cur, list):
                    cur = cur[int(part)] if part.isdigit() and len(cur) > int(part) else None
                elif isinstance(cur, dict):
                    cur = cur.get(part)
                else:
                    cur = None
                if cur is None:
                    break
            if cur not in (None, "", [], {}):
                if label.endswith("_ts"):
                    out[label[:-3]] = _ts(cur)
                elif label in ("created", "joined") and isinstance(cur, str) and cur[4:5] == "-":
                    out[label] = cur[:10]
                elif isinstance(cur, str):
                    out[label] = strip_tags(cur)[:300]
                else:
                    out[label] = cur
        return out

    return extract


@dataclass(frozen=True)
class Site:
    name: str
    url: str                                  # public profile URL; {u} = username
    check: str = "status"                     # status | json | absent | url
    probe: str | None = None                  # URL actually requested (default: url)
    marker: Any = None                        # json: callable(data)->bool; absent/url: substring
    category: str = "social"
    extract: Callable[[Any], dict] | None = None
    known: str = ""
    pattern: str | None = None                # usernames this site can't hold are skipped
    missing_status: tuple[int, ...] = (404, 410)
    method: str = "GET"
    body: Callable[[str], Any] | None = None  # JSON body builder for POST probes
    headers: dict[str, str] = field(default_factory=dict)
    browser_ua: bool = False


SITES: list[Site] = [
    # --- code & dev ------------------------------------------------------------------
    Site("GitHub", "https://github.com/{u}", category="code", known="github", browser_ua=True,
         pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"),
    Site("GitLab", "https://gitlab.com/{u}", "json", probe="https://gitlab.com/api/v4/users?username={u}",
         marker=lambda d: bool(d), category="code", known="gitlab",
         extract=lambda d: pick(name="0.name", state="0.state", avatar="0.avatar_url")(d)),
    Site("Codeberg", "https://codeberg.org/{u}", probe="https://codeberg.org/api/v1/users/{u}", category="code",
         known="forgejo", extract=pick(name="full_name", location="location", bio="description", created="created",
                                      avatar="avatar_url")),
    Site("Bitbucket", "https://bitbucket.org/{u}/", probe="https://api.bitbucket.org/2.0/workspaces/{u}",
         category="code", known="atlassian", extract=pick(name="name", created="created_on")),
    Site("Gitee", "https://gitee.com/{u}", probe="https://gitee.com/api/v5/users/{u}", category="code",
         known="y_project", extract=pick(name="name", bio="bio", created="created_at", avatar="avatar_url")),
    Site("SourceHut", "https://sr.ht/~{u}/", category="code", known="sircmpwn"),
    Site("Hugging Face", "https://huggingface.co/{u}", probe="https://huggingface.co/api/users/{u}/overview",
         category="code", known="julien-c",
         extract=pick(name="fullname", models="numModels", followers="numFollowers", created="createdAt",
                      avatar="avatarUrl")),
    Site("Docker Hub", "https://hub.docker.com/u/{u}", probe="https://hub.docker.com/v2/users/{u}",
         category="code", known="library",
         extract=pick(name="full_name", location="location", company="company", joined="date_joined",
                      avatar="gravatar_url")),
    Site("npm", "https://www.npmjs.com/~{u}", "json", probe="https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1",
         marker=lambda d: (d or {}).get("total", 0) > 0, category="code", known="sindresorhus",
         extract=pick(packages="total")),
    Site("RubyGems", "https://rubygems.org/profiles/{u}", probe="https://rubygems.org/api/v1/profiles/{u}.json",
         category="code", known="dhh"),
    Site("crates.io", "https://crates.io/users/{u}", probe="https://crates.io/api/v1/users/{u}", category="code",
         known="alexcrichton", extract=pick(name="user.name")),
    Site("Launchpad", "https://launchpad.net/~{u}", probe="https://api.launchpad.net/1.0/~{u}", category="code",
         known="sabdfl", extract=pick(name="display_name", created="date_created")),
    Site("Dev.to", "https://dev.to/{u}", probe="https://dev.to/api/users/by_username?url={u}", category="code",
         known="ben", extract=pick(name="name", bio="summary", location="location", joined="joined_at",
                                   twitter="twitter_username", github="github_username",
                                   avatar="profile_image")),
    Site("Hacker News", "https://news.ycombinator.com/user?id={u}", "json",
         probe="https://hacker-news.firebaseio.com/v0/user/{u}.json", marker=lambda d: bool(d), category="code",
         known="pg", extract=pick(karma="karma", created_ts="created", about="about")),
    Site("Lobsters", "https://lobste.rs/~{u}", category="code", known="jcs"),
    Site("Codewars", "https://www.codewars.com/users/{u}", probe="https://www.codewars.com/api/v1/users/{u}",
         category="code", known="jhoffner", extract=pick(name="name", clan="clan", honor="honor")),
    Site("HackerOne", "https://hackerone.com/{u}", category="security", known="jobert"),
    Site("Kaggle", "https://www.kaggle.com/{u}", category="code", known="abhishek", browser_ua=True),
    # --- social & content -------------------------------------------------------------
    Site("Mastodon (mastodon.social)", "https://mastodon.social/@{u}",
         probe="https://mastodon.social/api/v1/accounts/lookup?acct={u}", known="Gargron",
         pattern=r"^[A-Za-z0-9_]{1,30}$",
         extract=pick(name="display_name", bio="note", created="created_at", followers="followers_count",
                      avatar="avatar")),
    Site("Bluesky", "https://bsky.app/profile/{u}.bsky.social",
         probe="https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social",
         missing_status=(400, 404), known="jay", pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{2,17}$",
         extract=pick(name="displayName", bio="description", followers="followersCount", created="createdAt",
                      avatar="avatar")),
    Site("Telegram", "https://t.me/{u}", "absent", marker='<meta name="robots" content="noindex, nofollow">',
         known="durov", pattern=r"^[A-Za-z][A-Za-z0-9_]{4,31}$"),
    Site("Gravatar", "https://gravatar.com/{u}", "json", probe="https://gravatar.com/{u}.json",
         marker=lambda d: bool((d or {}).get("entry")), known="beau", missing_status=(404, 400),
         extract=pick(name="entry.0.displayName", location="entry.0.currentLocation", bio="entry.0.aboutMe",
                      avatar="entry.0.thumbnailUrl")),
    Site("Linktree", "https://linktr.ee/{u}", known="linktree"),
    Site("about.me", "https://about.me/{u}", known="about"),
    Site("Blogger", "https://{u}.blogspot.com/", known="googleblog", pattern=r"^[A-Za-z0-9-]{1,63}$"),
    Site("WordPress.com", "https://{u}.wordpress.com/", "url", marker="wordpress.com/typo", known="matt",
         pattern=r"^[a-z0-9]{4,63}$"),
    Site("Patreon", "https://www.patreon.com/{u}", category="content", known="patreon"),
    Site("Wattpad", "https://www.wattpad.com/user/{u}", probe="https://www.wattpad.com/api/v3/users/{u}",
         category="content", known="wattpad", missing_status=(400, 404),
         extract=pick(name="name", location="location", created="createDate")),
    Site("OpenStreetMap", "https://www.openstreetmap.org/user/{u}", category="content", known="Steve"),
    # --- media ----------------------------------------------------------------------
    Site("SoundCloud", "https://soundcloud.com/{u}", category="media", known="soundcloud"),
    Site("Vimeo", "https://vimeo.com/{u}", category="media", known="staff", pattern=r"^(?!\d+$)[A-Za-z0-9_]+$"),
    Site("Discogs", "https://www.discogs.com/user/{u}", probe="https://api.discogs.com/users/{u}", category="media",
         known="discogs", extract=pick(name="name", location="location", joined="registered")),
    Site("MyAnimeList", "https://myanimelist.net/profile/{u}", category="media", known="Xinil"),
    # --- gaming ---------------------------------------------------------------------
    Site("Steam", "https://steamcommunity.com/id/{u}", "absent", marker="<title>Steam Community :: Error</title>",
         category="gaming", known="gabelogannewell"),
    Site("Twitch", "https://www.twitch.tv/{u}", "json", probe="https://api.ivr.fi/v2/twitch/user?login={u}",
         marker=lambda d: bool(d), category="gaming", known="twitch", pattern=r"^[A-Za-z0-9_]{4,25}$",
         extract=lambda d: pick(name="0.displayName", bio="0.bio", created="0.createdAt", followers="0.followers",
                                banned="0.banned", avatar="0.logo")(d)),
    Site("Chess.com", "https://www.chess.com/member/{u}", probe="https://api.chess.com/pub/player/{u}",
         category="gaming", known="hikaru",
         extract=pick(name="name", location="location", joined_ts="joined", followers="followers",
                      avatar="avatar")),
    Site("Lichess", "https://lichess.org/@/{u}", probe="https://lichess.org/api/user/{u}", category="gaming",
         known="thibault", extract=pick(created_ts="createdAt", games="count.all", bio="profile.bio")),
    Site("osu!", "https://osu.ppy.sh/users/{u}", category="gaming", known="peppy"),
    Site("Speedrun.com", "https://www.speedrun.com/users/{u}", "json",
         probe="https://www.speedrun.com/api/v1/users?lookup={u}", marker=lambda d: bool((d or {}).get("data")),
         category="gaming", known="cheese"),
    Site("Monkeytype", "https://monkeytype.com/profile/{u}", probe="https://api.monkeytype.com/users/{u}/profile",
         category="gaming", known="miodec"),
    Site("itch.io", "https://{u}.itch.io/", category="gaming", known="leafo", pattern=r"^[A-Za-z0-9-]{2,63}$"),
    Site("Minecraft", "https://namemc.com/profile/{u}", probe="https://api.mojang.com/users/profiles/minecraft/{u}",
         category="gaming", known="Notch", missing_status=(404, 204), pattern=r"^[A-Za-z0-9_]{3,16}$"),
    Site("Roblox", "https://www.roblox.com/search/users?keyword={u}", "json",
         probe="https://users.roblox.com/v1/usernames/users", method="POST",
         body=lambda u: {"usernames": [u], "excludeBannedUsers": False},
         marker=lambda d: bool((d or {}).get("data")), category="gaming", known="Roblox",
         extract=lambda d: pick(name="data.0.displayName", id="data.0.id")(d)),
    Site("Duolingo", "https://www.duolingo.com/profile/{u}", "json",
         probe="https://www.duolingo.com/2017-06-30/users?username={u}", marker=lambda d: bool((d or {}).get("users")),
         category="gaming", known="luis",
         extract=pick(name="users.0.name", streak="users.0.streak", created_ts="users.0.creationDate")),
]
