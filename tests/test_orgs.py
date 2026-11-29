"""Company profile: imprint parsing, redirects, archived operators, registered vs self-described roles."""

import json

import httpx

from echoint.core.models import Finding, Relation, TargetType
from echoint.core.orgs import parse_imprint, related_sites, role_type
from echoint.core.pages import surname_mentions
from echoint.modules.base import PersonHints, ScanOptions

from conftest import collect

IMPRINT_NOW = """<html><body><p>Angaben gemäß § 5 DDG</p><p>Newco Digital GmbH</p><p>Musterweg 1</p>
<p>Geschäftsführer: Max Mustermann</p><p>Telefon: 0221 000</p><p>Registergericht: Amtsgericht Köln</p>
<p>Handelsregisternummer: HRB 200001</p><p>USt-IdNr.: DE123456789</p><p>Newco Digital GmbH ist Teil der Example Holding B.V.</p>
<footer><a href="https://www.example-holding.example/">Example Holding B.V.</a><a href="https://brand.example/blog">Blog</a></footer>
</body></html>"""
IMPRINT_OLD = """<html><body><p>Impressum</p><p>Oldco Digital GmbH</p><p>Geschäftsführer: Max Mustermann</p>
<p>Amtsgericht Köln HRB 100001</p></body></html>"""


def page(body: str) -> httpx.Response:
    return httpx.Response(200, text=body, headers={"content-type": "text/html"})


def test_parse_imprint_de_nl_uk():
    de = parse_imprint(IMPRINT_NOW, "https://brand.example/impressum")
    assert (de.legal_name, de.register, de.vat, de.jurisdiction) == (
        "Newco Digital GmbH", "Amtsgericht Köln HRB 200001", "DE123456789", "de")
    assert de.officers == [("Max Mustermann", "Geschäftsführer")] and de.part_of == ["Example Holding B.V."]
    nl = parse_imprint("<p>Colofon</p><p>Example Partner B.V.</p><p>KvK-nummer: 12345678</p><p>Bestuurder: Erika Musterfrau</p>")
    assert nl.register == "KVK 12345678" and nl.officers == [("Erika Musterfrau", "Bestuurder")]
    uk = parse_imprint("<p>Globex Ltd</p><p>Company No. 01234567</p><p>Directors: Jane Doe, John Smith</p>")
    assert uk.register == "Companies House 01234567" and [n for n, _ in uk.officers] == ["Jane Doe", "John Smith"]
    assert related_sites(IMPRINT_NOW, {"brand.example"}) == [("Example Holding B.V.", "example-holding.example")]


def test_role_types():
    assert role_type("Geschäftsführer", "https://a.example/impressum") == "registered"
    assert role_type("Geschäftsleiter", "https://a.example/ueber-uns") == "self-described"
    assert role_type("Geschäftsführer", "https://a.example/team") == "self-described"   # team page, not a legal statement


def test_org_profile_redirect_operator_history(make_ctx):
    from echoint.modules.orgprofile import OrgProfile

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if req.url.host == "old.example" and req.url.path == "/":
            return httpx.Response(301, headers={"location": "https://brand.example/"})
        if req.url.host == "brand.example" and req.url.path == "/":
            return page('<a href="/impressum">Impressum</a>')
        if req.url.host == "brand.example" and req.url.path.startswith("/impressum"):
            return page(IMPRINT_NOW)
        if "/cdx/" in url:
            if "old.example" in url:
                return httpx.Response(200, text=json.dumps([["timestamp", "original"],
                                                            ["20190101000000", "https://old.example/impressum"],
                                                            ["20240101000000", "https://old.example/impressum"]]))
            return httpx.Response(200, text="[]")
        if req.url.host == "web.archive.org":
            return page(IMPRINT_OLD)
        return httpx.Response(404)

    out = collect(OrgProfile(), "old.example", make_ctx(handler, main_target="old.example"))
    rels = {(r.src, r.rel, r.dst): r for r in out if isinstance(r, Relation)}
    assert ("domain:old.example", "redirects_to", "domain:brand.example") in rels
    assert ("organization:Newco Digital GmbH", "operates", "domain:brand.example") in rels
    assert ("organization:Newco Digital GmbH", "registered_as", "registration:Amtsgericht Köln HRB 200001") in rels
    old = rels[("organization:Oldco Digital GmbH", "operated", "domain:old.example")]
    assert (old.data["valid_from"], old.data["valid_to"]) == ("2019-01", "2024-01")
    assert ("organization:Oldco Digital GmbH", "preceded", "organization:Newco Digital GmbH") in rels
    officer = rels[("person:Max Mustermann", "officer_of", "organization:Newco Digital GmbH")]
    assert officer.data["role_type"] == "registered"
    assert ("organization:Newco Digital GmbH", "part_of", "organization:Example Holding B.V.") in rels


def test_surname_only_mention_is_a_low_lead(make_ctx):
    from echoint.modules.person import PersonPages

    review = "<title>Reviews</title><body>Danke an Herrn Doe von ACME für die Betreuung!</body>"
    ctx = make_ctx(lambda r: page(review),
                   options=ScanOptions(person=PersonHints(company="ACME", pages=["https://reviews.example/acme"])),
                   target_type=TargetType.PERSON)
    out = collect(PersonPages(), "Jane Doe", ctx)
    (rel,) = [r for r in out if isinstance(r, Relation) and r.rel == "mentioned_on"]
    assert rel.confidence == "low" and rel.data["match"] == "surname"
    assert not any(isinstance(r, Relation) and r.rel == "works_at" for r in out)
    assert surname_mentions("Herr Doe-Smith kam", "Doe") == []


def test_team_page_role_is_self_described(make_ctx):
    from echoint.modules.person import PersonPages

    team = "<title>Team | ACME GmbH</title><body><div>Jane Doe · Geschäftsleiterin</div></body>"
    ctx = make_ctx(lambda r: page(team) if r.url.host == "acme.example" else httpx.Response(404),
                   options=ScanOptions(person=PersonHints(domain="acme.example")), target_type=TargetType.PERSON)
    out = collect(PersonPages(), "Jane Doe", ctx)
    works = [r for r in out if isinstance(r, Relation) and r.rel == "works_at"]
    assert works and works[0].data["role_type"] == "self-described"
    assert all(isinstance(f, (Finding, Relation)) for f in out)


# --- official registers ---------------------------------------------------------------------

def jr(data, status=200):
    return httpx.Response(status, content=json.dumps(data).encode(), headers={"content-type": "application/json"})


def test_companies_house_officer_appointments(make_ctx):
    from echoint.modules.registers import CompaniesHouseOfficer

    def handler(req):
        assert req.headers["authorization"].startswith("Basic ")
        if req.url.path == "/search/officers":
            return jr({"items": [{"title": "Jane DOE", "links": {"self": "/officers/abc/appointments"},
                                  "date_of_birth": {"month": 1, "year": 1980}, "address_snippet": "1 Home Road"}]})
        return jr({"items": [{"appointed_to": {"company_name": "ACME LTD", "company_number": "01234567",
                                               "company_status": "active"}, "officer_role": "director",
                              "appointed_on": "2019-04-01", "resigned_on": "2023-06-30"}]})

    ctx = make_ctx(handler, keys={"companies_house": "k"}, options=ScanOptions(person=PersonHints(company="ACME")),
                   target_type=TargetType.PERSON)
    out = collect(CompaniesHouseOfficer(), "Jane Doe", ctx)
    (rel,) = [r for r in out if isinstance(r, Relation)]
    assert rel.rel == "officer_of" and rel.confidence == "high" and rel.data["role_type"] == "registered"
    assert (rel.data["valid_from"], rel.data["valid_to"], rel.data["status"]) == ("2019-04-01", "2023-06-30", "former")
    assert "1980" not in json.dumps([f.data for f in out if isinstance(f, Finding)])   # no date of birth / home address kept


def test_gleif_lei_and_parent(make_ctx):
    from echoint.modules.registers import Gleif

    def handler(req):
        if req.url.path.endswith("/direct-parent"):
            return jr({"data": {"id": "PARENTLEI", "attributes": {"entity": {"legalName": {"name": "Example Holding B.V."}}}}})
        return jr({"data": [{"id": "LEI123", "attributes": {
            "entity": {"legalName": {"name": "Newco Digital GmbH"}, "registeredAs": "HRB 200001", "jurisdiction": "DE",
                       "status": "ACTIVE", "legalAddress": {"city": "Köln"}},
            "registration": {"status": "ISSUED"}}}]})

    ctx = make_ctx(handler, options=ScanOptions(org_name="Newco Digital GmbH"))
    out = collect(Gleif(), "brand.example", ctx)
    rels = {(r.src, r.rel, r.dst) for r in out if isinstance(r, Relation)}
    assert ("organization:Newco Digital GmbH", "registered_as", "registration:LEI LEI123") in rels
    assert ("organization:Newco Digital GmbH", "part_of", "organization:Example Holding B.V.") in rels


def test_kvk_number_for_dutch_entity(make_ctx):
    from echoint.modules.registers import Kvk

    ctx = make_ctx(lambda r: jr({"resultaten": [{"kvkNummer": "12345678", "naam": "Example Holding B.V.", "type": "hoofdvestiging",
                                                 "adres": {"binnenlandsAdres": {"plaats": "Den Haag"}}}]}),
                   keys={"kvk": "k"})
    ctx.results.add(Finding("organization", "Example Holding B.V.", "org-profile", {}))
    out = collect(Kvk(), "brand.example", ctx)
    assert any(isinstance(r, Relation) and r.dst == "registration:KVK 12345678" for r in out)


def test_sec_edgar_needs_contact_and_keeps_filer_hits_only(make_ctx):
    from echoint.config import Config
    from echoint.modules.registers import SecEdgar

    hits = {"hits": {"hits": [
        {"_source": {"display_names": ["Doe Jane  (CIK 0000000001)", "ACME Corp  (ACME)  (CIK 0000000002)"],
                     "form": "4", "file_date": "2024-02-01"}},
        {"_source": {"display_names": ["Other Inc  (CIK 0000000003)"], "form": "10-K", "file_date": "2024-03-01"}}]}}
    ctx = make_ctx(lambda r: jr(hits), target_type=TargetType.PERSON)
    assert SecEdgar().available(ctx)[0] is False
    ctx.config = Config(settings={"contact": "https://example.org/contact"})
    out = collect(SecEdgar(), "Jane Doe", ctx)
    rels = [r for r in out if isinstance(r, Relation)]
    assert [r.dst for r in rels] == ["organization:ACME Corp"] and rels[0].data["forms"] == ["4"]
