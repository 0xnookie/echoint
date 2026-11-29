"""Corroborate unconfirmed account hits against the profiles already tied to the subject.

A username hit alone means "an account with this handle exists". It becomes the subject's account only with
independent evidence. This module looks for it on the candidate's own page:

- a link to a confirmed profile or to the subject's known domain (strong: confidence becomes high)
- the same photo as a confirmed profile (strong): identical file, or the same image resized / re-compressed
  (difference hash of the whole picture, with Pillow installed). This compares image files, never faces:
  no face detection, face recognition, or age/sex estimation. Only for self-audits, organisations and
  public figures; for self-audits the case also lists TinEye links to find copies of the photo on the web
- the subject's name as display name (weak: noted, confidence unchanged)
"""

from __future__ import annotations

import hashlib
import re
from typing import AsyncIterator
from urllib.parse import quote, urlsplit

from echoint.core.http import BROWSER_UA, SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType
from echoint.core.names import name_matches, split_name
from echoint.core.pages import page_text
from echoint.modules.base import Context, Module, register

STRONG = ("high", "confirmed")
AVATAR_SUBJECTS = {"self", "organisation", "organization", "public"}
_OG_IMAGE = re.compile(r"<meta[^>]+(?:property|name)=[\"'](?:og:image|twitter:image)[\"'][^>]+content=[\"']([^\"']+)", re.I)


def _mentions(text: str, company: str) -> bool:
    """The company's name (without legal suffix) appears in the text."""
    from echoint.core.orgs import _COMPANY_TAIL

    core = _COMPANY_TAIL.sub("", " " + company).strip().lower()
    return len(core) >= 3 and core in text.lower()


def _norm(url: str) -> str:
    p = urlsplit(url if "://" in url else "https://" + url)
    return f"{(p.hostname or '').removeprefix('www.')}{p.path.rstrip('/')}".lower()


@register
class AccountLinks(Module):
    name = "account-links"
    description = "Corroborate unconfirmed account hits: links to confirmed profiles, identical profile picture, display name"
    targets = (TargetType.USERNAME, TargetType.PERSON)
    category = "accounts"
    stage = 4   # after person-pivot
    timeout = 300

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        accounts = ctx.results.of_kind(Kind.ACCOUNT, Kind.PROFILE)
        confirmed = [f for f in accounts if f.data.get("confidence") in STRONG]
        candidates = [f for f in accounts if f.data.get("confidence") not in STRONG
                      and str(f.value).startswith("http")][:40]
        if not candidates and ctx.options.subject != "self":
            return
        person = target if ctx.target_type is TargetType.PERSON else ""
        names = list(dict.fromkeys(filter(None, [person, *[str(f.data.get("name") or "") for f in confirmed]])))
        anchors = {_norm(f.value) for f in confirmed if str(f.value).startswith("http")}
        anchors |= {_norm(u) for u in ctx.options.person.profiles}
        if ctx.options.person.domain:
            anchors.add(ctx.options.person.domain.lower().removeprefix("www."))
        use_avatars = ctx.options.subject in AVATAR_SUBJECTS
        known_pics: list[tuple[str, int | None, str]] = []   # (sha256, dhash, where)
        if use_avatars:
            for f in confirmed[:10]:
                url = f.data.get("avatar")
                if isinstance(url, str) and url.startswith("https://") and (h := await self.image_hash(ctx, url)):
                    known_pics.append((*h, str(f.data.get("site") or f.value)))
            if ctx.options.subject == "self":
                urls = [str(f.data["avatar"]) for f in confirmed if str(f.data.get("avatar") or "").startswith("https://")]
                if urls:
                    yield self.F(Kind.INFO, "Where are your profile pictures copied? (TinEye image-copy search)", {
                        "tineye": [f"https://tineye.com/search?url={quote(u, safe='')}" for u in urls[:6]],
                        "note": "TinEye finds copies of the same image, not other photos of the face; open the links yourself"})
        elif any(f.data.get("avatar") for f in confirmed):
            self.note("profile pictures not compared: only for self-audits, organisations and public figures (--subject)")
        if not (names or anchors or known_pics):
            self.note("no confirmed profile to compare the account hits against")
            return
        owner = ("person", person) if person else ("username", target)
        linked = 0
        for f in candidates:
            try:
                resp = await ctx.http.get(f.value, headers={"User-Agent": BROWSER_UA}, timeout=12, retries=0)
            except SourceError:
                continue
            if resp.status_code != 200 or "html" not in resp.headers.get("content-type", "html"):
                continue
            html = resp.text[:600_000]
            strong, weak = [], []
            own = _norm(f.value)
            hay = html.lower()
            for a in sorted(anchors):
                if a and a != own and (a in hay):
                    strong.append(f"links to {a}")
            if known_pics:
                pic = f.data.get("avatar") or (m.group(1) if (m := _OG_IMAGE.search(html)) else "")
                if isinstance(pic, str) and pic.startswith("https://") and (h := await self.image_hash(ctx, pic)):
                    where = same_photo(h, known_pics)
                    if where:
                        strong.append(f"same profile picture as {where}")
            text = page_text(html)
            company = ctx.options.person.company
            for n in names:
                first, last, _ = split_name(n)
                if last and name_matches(text, first, last):
                    if company and _mentions(text, company):
                        strong.append(f"shows the name {n} and the employer {company}")
                    else:
                        weak.append(f"shows the name {n}")
                    break
            if strong:
                linked += 1
                f.data["confidence"] = "high"
                f.data["link_status"] = "linked"
                f.data["link_evidence"] = strong + weak
                yield self.R(owner, "has_account", ("account", f.value), "high", "; ".join(strong + weak))
            else:
                f.data["link_status"] = "unconfirmed"
                if weak:
                    f.data["link_evidence"] = weak
        self.note(f"compared {len(candidates)} unconfirmed account(s) with {len(confirmed)} confirmed profile(s): "
                  f"{linked} linked")

    async def image_hash(self, ctx: Context, url: str) -> tuple[str, int | None] | None:
        try:
            resp = await ctx.http.get(url, timeout=10, retries=0)
        except SourceError:
            return None
        if resp.status_code != 200 or not resp.headers.get("content-type", "").startswith("image/"):
            return None
        data = resp.content[:2_000_000]
        return hashlib.sha256(data).hexdigest(), dhash(data)


def dhash(data: bytes) -> int | None:
    """64-bit difference hash of the whole picture (same photo survives resizing and re-compression).

    Needs Pillow (pip install "echoint[images]"); without it only identical files match.
    """
    try:
        import io

        from PIL import Image
    except ImportError:
        return None
    try:
        img = Image.open(io.BytesIO(data)).convert("L").resize((9, 8))
    except Exception:  # noqa: BLE001 - unreadable or unsupported image
        return None
    px = list(img.tobytes())   # mode L: one byte per pixel
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | (px[row * 9 + col] > px[row * 9 + col + 1])
    return bits


def same_photo(h: tuple[str, int | None], known: list[tuple[str, int | None, str]], max_distance: int = 6) -> str:
    """Where the same photo was seen: identical bytes, or a near-identical difference hash."""
    sha, dh = h
    for ksha, kdh, where in known:
        if sha == ksha:
            return where
        if dh is not None and kdh is not None and bin(dh ^ kdh).count("1") <= max_distance:
            return where
    return ""
