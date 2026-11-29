"""Build a fictional demo case (no real people) and render it as an ECHOINT console report.

    python scripts/make_demo.py docs/demo
Writes case.html / case.json there. Avatars are generated initials (needs Pillow; falls back to none).
"""

from __future__ import annotations

import base64
import io
import sys
import time
from pathlib import Path

from echoint import __version__
from echoint.core.models import Finding, ModuleRun, Relation, ScanReport, TargetType
from echoint.report import write_report


def avatar(initials: str, c1: tuple, c2: tuple) -> str:
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return ""
    size = 160
    img = Image.new("RGB", (size, size))
    d = ImageDraw.Draw(img)
    for y in range(size):  # diagonal-ish gradient
        t = y / size
        d.line([(0, y), (size, y)], fill=tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(3)))
    try:
        font = ImageFont.truetype("segoeuib.ttf", 64)
    except OSError:
        font = ImageFont.load_default()
    box = d.textbbox((0, 0), initials, font=font)
    d.text(((size - (box[2] - box[0])) / 2 - box[0], (size - (box[3] - box[1])) / 2 - box[1]), initials,
           fill=(255, 255, 255), font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def demo() -> ScanReport:
    P = "person:Jane Doe"
    r = ScanReport(target="Jane Doe", target_type=TargetType.PERSON, tool_version=__version__,
                   options={"purpose": "Demo case - fictional person and organisations"})
    r.started = time.time() - 212
    face = avatar("JD", (88, 80, 236), (219, 39, 119))
    gh = avatar("jd", (34, 34, 38), (60, 60, 70))
    add, rel = r.results.add, r.results.add_relation

    def acc(url, site, conf, ev, **data):
        add(Finding("account", url, data.pop("src", "person-wayback"), {"site": site, "confidence": conf,
                                                                       "evidence": ev, **data}))
        rel(Relation(P, "has_account", f"account:{url}", "person", conf, evidence=ev))

    acc("https://github.com/janedoe", "GitHub", "high", "GitHub user search", username="janedoe", name="Jane Doe",
        company="@acme-example", location="Berlin", created="2014-03-02", followers=412, avatar_data=gh,
        src="person-github")
    acc("https://www.linkedin.com/in/janedoe", "LinkedIn", "high", "provided by analyst",
        title="Jane Doe - Head of Platform - ACME GmbH | LinkedIn", src="person-profiles", avatar_data=face)
    acc("https://x.com/janedoe_dev", "Twitter / X", "high", "linked from GitHub profile", username="janedoe_dev",
        src="person-github")
    acc("https://www.instagram.com/jane.doe", "Instagram", "medium", "Wayback Machine archive",
        username="jane.doe", first_archived="2016-04", last_archived="2025-09")
    acc("https://myspace.com/janedoe", "MySpace", "medium", "Wayback Machine archive", username="janedoe",
        first_archived="2006-11", last_archived="2009-02", title="Jane Doe (janedoe) on Myspace")
    acc("https://www.linkedin.com/in/jane-doe-7f3a21", "LinkedIn", "low", "Wayback Machine archive",
        title="Jane Doe - Baker - Bread Ltd | LinkedIn", reasons=["likely namesake (a stronger match exists)"])
    add(Finding("profile", "https://gravatar.com/janedoe", "gravatar (pivot)", {
        "site": "Gravatar", "display_name": "Jane Doe", "location": "Berlin", "avatar_data": face},
        target="jane.doe@acme.example"))
    for site, url in (("Keybase", "https://keybase.io/janedoe"), ("Docker Hub", "https://hub.docker.com/u/janedoe"),
                      ("Hacker News", "https://news.ycombinator.com/user?id=janedoe")):
        add(Finding("account", url, "accounts (pivot)", {"site": site, "evidence": "live check"}, target="janedoe"))
    for org, role, conf, ev, extra in (
            ("ACME GmbH", "Head of Platform", "high", "named on the organisation's website https://acme.example/team",
             {"as_of": "2026-11"}),
            ("Globex AG", "Senior Engineer", "medium", "archived LinkedIn profile (as of 2019-06)", {"as_of": "2019-06"})):
        add(Finding("organization", org, "person-pages", {"context": ev, "role": role}))
        rel(Relation(P, "works_at" if org.startswith("ACME") else "worked_at", f"organization:{org}", "person-pages",
                     conf, evidence=ev, data={"role": role, **extra}))
    add(Finding("organization", "TU Berlin", "person-academic", {"type": "education"}))
    rel(Relation(P, "educated_at", "organization:TU Berlin", "person-academic", "medium", evidence="ORCID record"))
    add(Finding("location", "Berlin", "person-github", {"context": "GitHub profile"}))
    rel(Relation(P, "located_in", "location:Berlin", "person-github", "high", evidence="GitHub profile"))
    add(Finding("email", "jane.doe@acme.example", "person-emails", {
        "confidence": "high", "context": "name pattern first.last", "verified_by": ["Gravatar profile", "Hunter score 94"]}))
    rel(Relation(P, "has_email", "email:jane.doe@acme.example", "person-emails", "high",
                 evidence="matches name pattern; exists per Gravatar, Hunter"))
    rel(Relation(P, "has_username", "username:janedoe", "person-pivot", "high", evidence="handle of GitHub profile"))
    rel(Relation("account:https://github.com/janedoe", "same_as", "account:https://x.com/janedoe_dev", "person-github",
                 "high", evidence="GitHub profile link"))
    rel(Relation(P, "affiliated_with", "domain:acme.example", "person-pages", "medium", evidence="work email domain"))
    add(Finding("url", "https://acme.example/team", "person-pages", {
        "category": "mention", "title": "Team | ACME GmbH", "role": "Head of Platform",
        "snippet": "Jane Doe · Head of Platform", "confidence": "high", "avatar_data": face}))
    rel(Relation(P, "mentioned_on", "url:https://acme.example/team", "person-pages", "high",
                 evidence="Jane Doe · Head of Platform"))
    add(Finding("stealer", "Infostealer infection 2026-08-14", "hudsonrock (pivot)", {
        "stealer_family": "Lumma", "operating_system": "Windows 11 Pro", "corporate_services": 7, "user_services": 63},
        severity="critical", target="jane.doe@acme.example"))
    for name, date, n, classes, sev in (
            ("Adobe", "2013-10-04", 152445165, ["Email addresses", "Password hints", "Passwords", "Usernames"], "high"),
            ("LinkedIn", "2012-05-05", 164611595, ["Email addresses", "Passwords"], "high"),
            ("Canva", "2019-05-24", 137272116, ["Email addresses", "Names", "Usernames"], "medium")):
        add(Finding("breach", name, "xposedornot (pivot)", {"title": name, "breach_date": date, "accounts": n,
                                                             "data_classes": classes}, severity=sev,
                    target="jane.doe@acme.example"))
    add(Finding("url", "https://speakers.example-conf.dev/jane-doe", "person-pages", {
        "category": "mention", "title": "Speakers | ExampleConf 2025", "role": "Speaker", "confidence": "medium",
        "snippet": "Jane Doe · Speaker · Platform engineering at ACME"}))
    add(Finding("info", "Address patterns tried at acme.example: 11, verified: 1", "person-emails"))
    for name, status, n, t, err in (("person-pages", "ok", 9, 4.1, ""), ("person-github", "ok", 7, 10.2, ""),
                                    ("person-wayback", "ok", 6, 61.3, ""), ("person-academic", "ok", 2, 1.4, ""),
                                    ("person-emails", "ok", 2, 22.8, ""), ("person-pivot", "ok", 14, 104.0, "pivoted on 3 identifier(s)"),
                                    ("avatars", "ok", 3, 2.2, ""), ("person-web", "skipped", 0, 0, "no web search provider"),
                                    ("person-wikidata", "skipped", 0, 0, "settings.contact not set"),
                                    ("hudsonrock", "timeout", 1, 100.0, "timed out after 100s (partial results kept)")):
        r.runs.append(ModuleRun(name=name, status=status, findings=n, new=n, duration=t, error=err or None,
                                stage=2 if name in ("person-pivot",) else 3 if name == "avatars" else 1))
    r.finished = time.time()
    return r


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/demo")
    report = demo()
    for ext in ("html", "json"):
        print(write_report(report, out / f"case.{ext}"))
