"""Company staff discovery, people <-> address links and credential-exposure relations."""

import json

import httpx

from echoint.core.exposure import email_pattern, link_people_to_emails, password_exposure
from echoint.core.graph import build_graph
from echoint.core.models import Finding, Relation, ScanReport, TargetType
from echoint.core.pages import extract_people
from echoint.modules.base import ScanOptions
from echoint.report.html import build_view

from conftest import collect


def html(body: str) -> httpx.Response:
    return httpx.Response(200, text=f"<html><head><title>ACME GmbH</title></head><body>{body}</body></html>",
                          headers={"content-type": "text/html"})


def test_extract_people_from_team_and_imprint_text():
    team = extract_people("Unser Team · Jane Doe · Head of Platform · Max Mustermann Geschäftsführer · Wir suchen Senior Developer")
    assert ("Jane Doe", "Head of Platform") in team and ("Max Mustermann", "Geschäftsführer") in team
    assert not any(n.startswith(("Wir", "Unser")) for n, _ in team)
    imprint = extract_people("Impressum · Geschäftsführer: Jürgen Müller, Anna Schmidt · Amtsgericht Köln")
    assert [n for n, _ in imprint] == ["Jürgen Müller", "Anna Schmidt"]


def test_employees_current_and_former_staff(make_ctx):
    from echoint.modules.employees import Employees

    live_team = html('<a href="/team">Team</a><div>Jane Doe · Head of Platform</div><div>Max Mustermann · Geschäftsführer</div>')
    old_team = html("<div>Max Mustermann · Geschäftsführer</div><div>Lisa Weber · Projektmanagerin</div>")

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if req.url.host == "web.archive.org" and "/cdx/" in url:
            return httpx.Response(200, text=json.dumps([["timestamp", "original"],
                                                        ["20190301000000", "https://acme.example/team"]]))
        if req.url.host == "web.archive.org":
            return old_team
        if req.url.host in ("acme.example", "www.acme.example"):
            return live_team
        return httpx.Response(404)

    ctx = make_ctx(handler, main_target="acme.example")
    out = collect(Employees(), "acme.example", ctx)
    people = {f.value: f for f in out if isinstance(f, Finding) and f.kind == "person"}
    assert people["Jane Doe"].data["status"] == "current" and people["Jane Doe"].data["role"] == "Head of Platform"
    assert people["Lisa Weber"].data["status"] == "former" and people["Lisa Weber"].data["last_seen"] == "2019-03"
    assert people["Max Mustermann"].data["first_seen"] == "2019-03"   # on the 2019 page and still listed today
    rels = {(r.src, r.rel) for r in out if isinstance(r, Relation)}
    assert ("person:Jane Doe", "works_at") in rels and ("person:Lisa Weber", "worked_at") in rels


def test_employees_passive_uses_archives_only(make_ctx):
    from echoint.modules.employees import Employees

    hosts = []

    def handler(req):
        hosts.append(req.url.host)
        if req.url.host == "web.archive.org" and "/cdx/" in str(req.url):
            return httpx.Response(200, text=json.dumps([["timestamp", "original"],
                                                        ["20190301000000", "https://acme.example/team"]]))
        if req.url.host == "web.archive.org":
            return html("<div>Lisa Weber · Projektmanagerin</div>")
        return httpx.Response(404)

    out = collect(Employees(), "acme.example", make_ctx(handler, options=ScanOptions(passive=True), main_target="acme.example"))
    assert "acme.example" not in hosts and "www.acme.example" not in hosts
    # archived-only, and today's team page wasn't read: no evidence she left, so the status stays unknown
    (lisa,) = [f for f in out if isinstance(f, Finding) and f.kind == "person"]
    assert lisa.data["status"] == "unknown" and "wasn't read" in lisa.data["status_basis"]


def test_password_exposure_classification():
    hibp = Finding("breach", "Forum", "hibp", {"data_classes": ["Email addresses", "Passwords"]})
    xon = Finding("breach", "Shop", "xposedornot", {"data_classes": ["Passwords"], "password_risk": "plaintext"})
    names = Finding("breach", "News", "hibp", {"data_classes": ["Email addresses", "Names"]})
    stealer = Finding("stealer", "Infostealer infection 2025-12-03", "hudsonrock", {})
    assert password_exposure(hibp) == "password"
    assert password_exposure(xon) == "plaintext"
    assert password_exposure(names) is None
    assert password_exposure(stealer) == "stolen"
    # HIBP flags: spam lists and fabricated breaches never count as leaked passwords
    spam = Finding("breach", "Spam", "hibp", {"data_classes": ["Passwords"], "spam_list": True})
    fake = Finding("breach", "Fake", "hibp", {"data_classes": ["Passwords"], "fabricated": True})
    logs = Finding("breach", "Logs", "hibp", {"data_classes": ["Email addresses"], "stealer_log": True})
    assert password_exposure(spam) is None and password_exposure(fake) is None
    assert password_exposure(logs) == "stolen"
    from echoint.modules.breaches import breach_severity
    assert breach_severity(["Passwords"], {"spam_list": True}) == "low"
    assert breach_severity(["Passwords"]) == "high"


def test_credential_edges_are_graded_by_evidence():
    from echoint.core.exposure import credential_confidence

    unknown_risk = Finding("breach", "Shop", "xposedornot", {"data_classes": ["Names"], "password_risk": "unknown"})
    assert password_exposure(unknown_risk) is None          # "unknown" alone is no password leak
    leakcheck = Finding("breach", "SomeLeak", "leakcheck", {"password_leaked": True, "password_scope": "address"})
    assert password_exposure(leakcheck) == "password" and credential_confidence(leakcheck) == "low"
    unverified = Finding("breach", "Forum", "hibp", {"data_classes": ["Passwords"], "verified": False})
    verified = Finding("breach", "Forum", "hibp", {"data_classes": ["Passwords"], "verified": True})
    assert credential_confidence(unverified) == "medium" and credential_confidence(verified) == "high"


def test_hudsonrock_keeps_no_device_identifiers(make_ctx):
    from echoint.modules.breaches import HudsonRock

    payload = {"stealers": [{"date_compromised": "2025-12-03T00:00:00Z", "stealer_family": "X", "computer_name": "JANE-PC",
                             "ip": "198.51.100.7", "malware_path": "C:\\\\Users\\\\jane\\\\x.exe", "operating_system": "Windows 11",
                             "total_corporate_services": 6, "top_passwords": ["p***"], "top_logins": ["j***"]}]}
    ctx = make_ctx(lambda r: httpx.Response(200, json=payload), target_type=TargetType.EMAIL, main_target="jane@acme.example")
    (f,) = collect(HudsonRock(), "jane@acme.example", ctx)
    dump = json.dumps(f.data)
    for secret in ("JANE-PC", "198.51.100.7", "x.exe", "p***", "j***"):
        assert secret not in dump


def test_people_linked_to_addresses_by_pattern():
    findings = [Finding("person", "Jane Doe", "employees", {"status": "current"}),
                Finding("person", "Jürgen Müller", "employees", {"status": "current"}),
                Finding("email", "jane.doe@acme.example", "crawl", {}),
                Finding("email", "juergen.mueller@acme.example", "crawl", {}),
                Finding("email", "info@acme.example", "crawl", {"role_address": True})]
    links = {(r.src, r.dst, r.confidence) for r in link_people_to_emails(findings)}
    assert ("person:Jane Doe", "email:jane.doe@acme.example", "high") in links
    assert ("person:Jürgen Müller", "email:juergen.mueller@acme.example", "high") in links
    assert not any("info@" in dst for _, dst, _ in links)
    assert email_pattern(findings, "acme.example") == ("first.last", 2)


def test_email_pattern_learns_every_format_but_links_only_personal_ones():
    findings = [Finding("person", "Jonas Meier", "employees", {"status": "current"}),
                Finding("person", "Lisa Weber", "employees", {"status": "current"}),
                Finding("person", "Jane Doe", "employees", {"status": "current"}),
                Finding("email", "meier@acme.example", "crawl", {}),
                Finding("email", "weber@acme.example", "crawl", {}),
                # ECHOINT's own guesses are never evidence of a format or of whose address it is
                Finding("email", "jane.doe@acme.example", "person-emails", {"guess": "possible", "confidence": "low"}),
                Finding("email", "j.doe@acme.example", "person-emails", {"probable": True, "confidence": "low"})]
    assert email_pattern(findings, "acme.example") == ("last", 2)
    assert link_people_to_emails(findings) == []   # a surname alone doesn't pin an address to one person
    # last.first is told apart from first.last by the names, not the shape
    swapped = [Finding("person", "Jane Doe", "employees", {}), Finding("email", "doe.jane@acme.example", "crawl", {})]
    assert email_pattern(swapped, "acme.example") == ("last.first", 1)


def test_guess_helpers():
    from echoint.core.names import address_pattern, guess_addresses
    from echoint.core.pages import address_formats

    assert [a for a, _ in guess_addresses("Jane", "Doe", "acme.example")] == [
        "jane.doe@acme.example", "jdoe@acme.example", "jane@acme.example", "janedoe@acme.example",
        "j.doe@acme.example"]
    assert guess_addresses("Jane", "Doe", "acme.example", "last")[0] == ("doe@acme.example", "last")
    # the company's format comes in both spellings of an umlaut before any other format
    assert [a for a, _ in guess_addresses("Jürgen", "Müller", "acme.de", "f.last", limit=3)] == [
        "j.mueller@acme.de", "j.muller@acme.de", "juergen.mueller@acme.de"]
    assert address_pattern("Dr. Jonas Meier", "j.meier@acme.de") == "f.last"
    assert address_pattern("Jonas Meier", "info@acme.de") is None
    text = ("Unser Team  Jonas Meier · Geschäftsführer · meier@acme.de   Anna Maria Schmidt, Buchhaltung, "
            "anna.schmidt@acme.de   Office Manager office@acme.de   Kontakt: info@acme.de " + "x " * 120 +
            "jonas.meier@acme.de")
    assert address_formats(text, "acme.de") == {"meier@acme.de": ("last", "Jonas Meier"),
                                                "anna.schmidt@acme.de": ("first.last", "Anna Maria Schmidt")}


def test_a_guess_never_taints_a_real_finding():
    from echoint.core.models import ResultSet

    real = {"confidence": "high", "context": "listed next to the name on acme.example"}
    guess = {"confidence": "low", "guess": "possible", "probable": False, "pattern": "flast", "rank": 2,
             "context": "possible: a common address format (flast), unverified"}
    for first, second in ((guess, real), (real, guess)):
        rs = ResultSet()
        rs.add(Finding("email", "jdoe@acme.example", "a", dict(first)))
        rs.add(Finding("email", "jdoe@acme.example", "b", dict(second)))
        (f,) = list(rs)
        assert f.data == real


def _org_report() -> ScanReport:
    r = ScanReport(target="acme.example", target_type=TargetType.DOMAIN, tool_version="t")
    add = r.results.add
    add(Finding("person", "Jane Doe", "employees", {"status": "current", "role": "CTO", "organization": "ACME"}))
    add(Finding("person", "Lisa Weber", "employees", {"status": "former", "organization": "ACME"}))
    add(Finding("email", "jane.doe@acme.example", "crawl", {}))
    add(Finding("breach", "Forum", "hibp", {"title": "Forum", "breach_date": "2019-08-14",
                                            "data_classes": ["Passwords"]}, severity="high", target="jane.doe@acme.example"))
    add(Finding("breach", "SiteBreach", "hibp-domain", {"data_classes": ["Passwords"], "scope": "the website itself"},
                severity="high"))
    r.finished = r.started + 1
    return r


def test_graph_has_credential_relation_without_secrets():
    g = build_graph(_org_report())
    edges = {(e["src"], e["rel"], e["dst"]): e for e in g["edges"]}
    leak = edges[("email:jane.doe@acme.example", "password_leaked_in", "breach:Forum")]
    assert leak["data"]["exposure"] == "password" and leak["data"]["breach_date"] == "2019-08-14"
    assert not any(k in json.dumps(leak).lower() for k in ("hash\":", "plaintext\":", "password\":"))
    assert ("person:Jane Doe", "uses_email", "email:jane.doe@acme.example") in edges
    # a breach of the organisation's own website stays an 'exposed in' fact about the domain
    assert ("domain:acme.example", "exposed_in", "breach:SiteBreach") in edges


def test_view_people_roster_and_credentials():
    v = build_view(_org_report())
    rows = {p["name"]: p for p in v["people"]["rows"]}
    assert rows["Jane Doe"]["exposure"][0]["e"] == "password"
    assert rows["Jane Doe"]["emails"][0] == {"v": "jane.doe@acme.example", "c": "high", "p": False}
    assert rows["Lisa Weber"]["emails"] == [{"v": "lisa.weber@acme.example", "c": "low", "p": True}]  # probable only
    assert v["people"]["pattern"] == "first.last@acme.example"
    (cred,) = v["credentials"]
    assert cred["id"] == "jane.doe@acme.example" and cred["people"] == ["Jane Doe"]
    assert v["identity"]["avatars"] == []   # staff never become the organisation's face


def test_identity_marks_guessed_addresses_and_lists_them_last():
    r = ScanReport(target="Jane Doe", target_type=TargetType.PERSON, tool_version="t")
    r.results.add(Finding("email", "jane.doe@acme.example", "person-emails",
                          {"confidence": "low", "guess": "probable", "probable": True}))
    r.results.add_relation(Relation("person:Jane Doe", "has_email", "email:jane.doe@acme.example", "person-emails",
                                    "low"))
    r.results.add(Finding("email", "jane@private.example", "person-pgp", {"confidence": "high"}))
    r.finished = r.started + 1
    emails = build_view(r)["identity"]["emails"]
    assert emails == [{"v": "jane@private.example", "c": "high", "p": False},
                      {"v": "jane.doe@acme.example", "c": "low", "p": True}]
    # the guess keeps only its own 'has_email' edge: no derived 'uses email' claim
    edges = {(e["rel"], e["dst"]) for e in build_graph(r)["edges"]}
    assert ("uses_email", "email:jane.doe@acme.example") not in edges
    assert ("has_email", "email:jane.doe@acme.example") in edges
