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


def demo_person2() -> ScanReport:
    P = "person:Max Mustermann"
    r = ScanReport(target="Max Mustermann", target_type=TargetType.PERSON, tool_version=__version__,
                   options={"purpose": "Demo case - authorised assessment of ACME staff (fictional)"})
    r.started = time.time() - 4 * 86400
    add, rel = r.results.add, r.results.add_relation
    add(Finding("account", "https://www.xing.com/profile/max_mustermann", "person-wayback",
                {"site": "XING", "confidence": "high", "title": "Max Mustermann - IT-Leiter - ACME GmbH | XING"}))
    rel(Relation(P, "has_account", "account:https://www.xing.com/profile/max_mustermann", "person-wayback", "high",
                 evidence="Wayback Machine archive"))
    add(Finding("organization", "ACME GmbH", "person-pages", {"role": "IT-Leiter"}))
    rel(Relation(P, "works_at", "organization:ACME GmbH", "person-pages", "high", evidence="team page",
                 data={"role": "IT-Leiter"}))
    add(Finding("email", "m.mustermann@acme.example", "person-emails", {"confidence": "medium",
                                                                       "verified_by": ["present in breach data"]}))
    rel(Relation(P, "has_email", "email:m.mustermann@acme.example", "person-emails", "medium", evidence="breach data"))
    add(Finding("breach", "Dropbox", "xposedornot (pivot)", {"title": "Dropbox", "breach_date": "2012-07-01",
                                                              "data_classes": ["Email addresses", "Passwords"]},
                severity="high", target="m.mustermann@acme.example"))
    r.runs += [ModuleRun("person-pages", "ok", 3, 3, 3.2), ModuleRun("person-wayback", "ok", 2, 2, 41.0),
               ModuleRun("person-emails", "ok", 1, 1, 18.5)]
    r.finished = r.started + 63
    return r


def demo_domain() -> ScanReport:
    r = ScanReport(target="acme.example", target_type=TargetType.DOMAIN, tool_version=__version__,
                   options={"purpose": "Demo case - external footprint of ACME (fictional)"})
    r.started = time.time() - 9 * 86400
    add = r.results.add
    for i, host in enumerate(["www", "mail", "vpn", "shop", "staging", "jira", "old"]):
        ip = f"203.0.113.{10 + i}"
        add(Finding("subdomain", f"{host}.acme.example", "crtsh", {"ips": [ip] if host != "old" else [],
                                                                    "resolved": host != "old"}))
        if host != "old":
            add(Finding("ip", ip, "resolve", {"hostnames": [f"{host}.acme.example"], "asn": "AS64500 EXAMPLE-NET"}))
    add(Finding("issue", "Possible subdomain takeover: old.acme.example", "resolve",
                {"category": "takeover", "detail": "CNAME points to a non-existent GitHub Pages site"}, severity="high"))
    add(Finding("issue", "No DMARC record", "dns", {"category": "email-security"}, severity="medium"))
    add(Finding("url", "https://staging.acme.example/.env", "wayback", {"category": "sensitive-file",
                                                                         "first_seen": "2021-03-02"}, severity="medium"))
    add(Finding("stealer", "4 employee(s) and 37 user(s) of acme.example infected by infostealers", "hudsonrock",
                {"employees": 4, "users": 37}, severity="critical"))
    add(Finding("tech", "Microsoft 365", "dns", {"category": "email", "evidence": "MX"}))
    add(Finding("port", "203.0.113.12:443", "ip-enrich", {"ip": "203.0.113.12"}))
    add(Finding("vuln", "CVE-2024-3400", "ip-enrich", {"ips": ["203.0.113.12"]}, severity="low"))
    add(Finding("archive", "web.archive.org: acme.example", "wayback", {"years_with_captures": ["2009", "2014", "2019", "2024"],
                                                                        "first_capture": "2009-05-01", "last_capture": "2026-10-30"}))

    # staff (fictional): current from the live team page / LinkedIn titles, former from archived team pages
    org = "ACME GmbH"
    add(Finding("organization", org, "employees", {"domain": "acme.example"}))
    r.results.add_relation(Relation("organization:" + org, "has_domain", "domain:acme.example", "employees", "high",
                                    ["organisation website"]))
    staff = [
        ("Jane Doe", "Head of Platform", "current", "2019-04", "2026-11", "high", "team page, LinkedIn", avatar("JD", (124, 92, 255), (236, 72, 153))),
        ("Max Mustermann", "Geschäftsführer", "current", "2014-02", "2026-11", "high", "team page, archived team page", avatar("MM", (34, 197, 94), (14, 165, 233))),
        ("Erika Musterfrau", "Head of Sales", "current", "2021-06", "2026-11", "high", "team page", avatar("EM", (245, 158, 11), (239, 68, 68))),
        ("Tom Becker", "DevOps Engineer", "current", "2026-11", "2026-11", "medium", "LinkedIn", ""),
        ("Lisa Weber", "Projektmanagerin", "former", "2016-03", "2022-09", "medium", "archived team page", ""),
        ("Jonas Schmidt", "Senior Developer", "former", "2018-01", "2023-05", "medium", "archived team page, LinkedIn", ""),
        ("Anna Klein", "Marketing", "unknown", "", "", "low", "XING", ""),
    ]
    for name, role, status, first, last, conf, srcs, img in staff:
        data = {"role": role, "status": status, "organization": org, "first_seen": first, "last_seen": last,
                "confidence": conf, "context": f"{status} staff · {srcs}",
                "evidence_urls": ["https://acme.example/team" if "team page" in srcs else "https://www.linkedin.com/in/example"]}
        if img:
            data["avatar_data"] = img
        add(Finding("person", name, "employees", data))
        rel = "worked_at" if status == "former" else "works_at"
        r.results.add_relation(Relation(f"person:{name}", rel, f"organization:{org}", "employees",
                                        conf if status != "unknown" else "low", [f"{srcs} ({role})"],
                                        data={"role": role, "status": status,
                                              "as_of": last if status == "former" else f"since {first}"}))
    # company profile (org-profile): operator, register entry, earlier operator, brand redirect, group
    add(Finding("organization", org, "org-profile", {
        "legal_name": org, "register": "Amtsgericht Musterstadt HRB 12345", "vat": "DE000000000", "jurisdiction": "de",
        "status": "current", "first_seen": "2021-09", "last_seen": "2026-11", "imprint": "https://acme.example/impressum"}))
    add(Finding("organization", "ACME Digital GmbH", "org-profile", {
        "legal_name": "ACME Digital GmbH", "register": "Amtsgericht Musterstadt HRB 9876", "status": "former",
        "first_seen": "2014-03", "last_seen": "2021-06", "context": "earlier operator of acme-digital.example (archived imprints)"}))
    add(Finding("organization", "Example Holding B.V.", "org-profile", {"context": "parent named in the imprint"}))
    r.results.add_relation(Relation("domain:acme-digital.example", "redirects_to", "domain:acme.example", "org-profile",
                                    "high", ["https://acme-digital.example/ -> https://acme.example/"],
                                    data={"as_of": "2026-11"}))
    r.results.add_relation(Relation(f"organization:{org}", "operates", "domain:acme.example", "org-profile", "high",
                                    ["imprint https://acme.example/impressum"], data={"valid_from": "2021-09"}))
    r.results.add_relation(Relation(f"organization:{org}", "registered_as", "registration:Amtsgericht Musterstadt HRB 12345",
                                    "org-profile", "high", ["stated in the imprint"]))
    r.results.add_relation(Relation("organization:ACME Digital GmbH", "operated", "domain:acme-digital.example",
                                    "org-profile", "high", ["archived imprints 2014-03 - 2021-06"],
                                    data={"valid_from": "2014-03", "valid_to": "2021-06"}))
    r.results.add_relation(Relation("organization:ACME Digital GmbH", "preceded", f"organization:{org}", "org-profile",
                                    "medium", ["operated acme-digital.example until 2021-06"]))
    r.results.add_relation(Relation(f"organization:{org}", "part_of", "organization:Example Holding B.V.", "org-profile",
                                    "high", ["imprint: part of Example Holding B.V."]))
    r.results.add_relation(Relation("person:Max Mustermann", "officer_of", f"organization:{org}", "org-profile", "high",
                                    ["named in the imprint as Geschäftsführer"],
                                    data={"role": "Geschäftsführer", "role_type": "registered", "as_of": "2026-11"}))

    # work addresses (pattern first.last) and their exposure - facts only, never passwords
    for addr in ("jane.doe@acme.example", "max.mustermann@acme.example", "jonas.schmidt@acme.example",
                 "tom.becker@acme.example"):
        add(Finding("email", addr, "email-pivot", {"exposed": True}, severity="medium"))
    add(Finding("email", "info@acme.example", "crawl", {"role_address": True}))
    add(Finding("breach", "ExampleForum", "hibp", {"title": "Example Forum", "breach_date": "2019-08-14",
                                                   "data_classes": ["Email addresses", "Passwords", "Usernames"],
                                                   "verified": True}, severity="high", target="jane.doe@acme.example"))
    add(Finding("breach", "ExampleForum", "hibp", {"title": "Example Forum", "breach_date": "2019-08-14",
                                                   "data_classes": ["Email addresses", "Passwords", "Usernames"],
                                                   "verified": True}, severity="high", target="jonas.schmidt@acme.example"))
    add(Finding("breach", "PrintShop2021", "xposedornot", {"title": "PrintShop2021", "breach_date": "2021-02-01",
                                                          "data_classes": ["Email addresses", "Passwords"],
                                                          "password_risk": "plaintext"}, severity="high",
                target="max.mustermann@acme.example"))
    add(Finding("breach", "NewsletterTool", "hibp", {"title": "Newsletter Tool", "breach_date": "2023-04-02",
                                                    "data_classes": ["Email addresses", "Names"]}, severity="medium",
                target="max.mustermann@acme.example"))
    add(Finding("stealer", "Credentials for tom.becker@acme.example captured by infostealer malware", "hudsonrock",
                {"date_compromised": "2025-12-03", "stealer_family": "ExampleStealer", "corporate_services": 6,
                 "advice": "Credentials saved on that computer are compromised: rotate passwords, revoke sessions."},
                severity="critical", target="tom.becker@acme.example"))
    r.runs += [ModuleRun("crtsh", "ok", 7, 7, 12.0), ModuleRun("wayback", "ok", 2, 2, 30.1),
               ModuleRun("dns", "ok", 3, 3, 0.4), ModuleRun("hudsonrock", "ok", 1, 1, 2.0),
               ModuleRun("employees", "ok", 8, 8, 41.7, notes=["7 people: 4 current, 2 former"]),
               ModuleRun("resolve", "ok", 13, 6, 0.3, stage=2),
               ModuleRun("email-pivot", "ok", 9, 9, 22.4, stage=3,
                         notes=["address pattern first.last@acme.example (seen 2x); 5 staff address(es) derived from it"])]
    r.finished = r.started + 51
    return r


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/demo")
    report = demo()
    for ext in ("html", "json"):
        print(write_report(report, out / f"case.{ext}"))
    cases = Path(sys.argv[2] if len(sys.argv) > 2 else "docs/demo-cases")
    import json as _json

    from echoint.casemeta import init_case

    metas = {
        "jane-doe": dict(purpose="Demo case - fictional self-audit", subject="self", authorisation="own data"),
        "max-mustermann": dict(purpose="Demo case - fictional due diligence", subject="public",
                               authorisation="DD-2026-001 (fictional)"),
        "acme-example": dict(purpose="Demo case - external footprint of ACME (fictional)", subject="organisation",
                             authorisation="SE assessment ENG-2026-07 (fictional)",
                             legal_basis="GDPR Art. 6(1)(f) legitimate interest (fictional LIA)"),
    }
    for folder, rep in (("jane-doe", report), ("max-mustermann", demo_person2()), ("acme-example", demo_domain())):
        print(write_report(rep, cases / folder / "case.json"))
        init_case(cases / folder, title=rep.target, retention_days=365, force=True, **metas[folder])
        meta = _json.loads((cases / folder / "meta.json").read_text(encoding="utf-8"))
        meta["created"], meta["retain_until"] = "2026-11-29", "2027-11-29"   # stable demo files
        (cases / folder / "meta.json").write_text(_json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    # two scans of the same target: the console's Changes page shows what the newer one added
    earlier = demo()
    earlier.started -= 30 * 86400
    for key in [k for k in list(earlier.results._items) if k[0] in ("breach", "stealer")]:
        del earlier.results._items[key]
    print(write_report(earlier, cases / "jane-doe" / "01-person-jane-doe.json"))
    print(write_report(report, cases / "jane-doe" / "02-person-jane-doe.json"))
