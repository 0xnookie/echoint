"""Autonomous discovery: company -> domain, emails and handles from the name alone, namesake guards."""

import asyncio

import httpx

from conftest import FakeResolver, collect
from echoint.core.models import Finding, Relation, TargetType
from echoint.core.orgs import domain_candidates, is_company_name, resolve_company_domain
from echoint.modules.base import PersonHints, ScanOptions


def page(body, status=200):
    return httpx.Response(status, text=body, headers={"content-type": "text/html"})


def test_company_names_and_domain_candidates():
    assert is_company_name("Example Partner B.V.") and is_company_name("ACME GmbH") and not is_company_name("Jane Doe")
    assert domain_candidates("Example Partner B.V.")[:3] == ["example-partner.nl", "example-partner.com", "example-partner.eu"]
    assert domain_candidates("Müller Digital GmbH")[0] == "mueller-digital.de"


def test_resolve_company_domain_verifies_the_site_and_follows_redirects(make_ctx):
    dns = FakeResolver({("example-partner.com", "A"): ["203.0.113.5"], ("example-partner.nl", "A"): ["203.0.113.6"]})

    def handler(req):
        if req.url.host == "example-partner.nl":
            return page("<title>Domain for sale</title>")                      # resolves, but not the company
        if req.url.host == "example-partner.com":
            return httpx.Response(301, headers={"location": "https://www.partner-brand.example/"})
        if req.url.host == "www.partner-brand.example":
            return page("<footer>Impressum · Example Partner B.V. · Den Haag</footer>")
        return httpx.Response(404)

    ctx = make_ctx(handler, dns=dns)
    domain, why = asyncio.run(resolve_company_domain(ctx, "Example Partner B.V."))
    assert domain == "partner-brand.example" and "legal name" in why and "redirects" in why


def test_person_pgp_finds_addresses_in_key_user_ids(make_ctx):
    from echoint.modules.discovery import PersonPGP

    index = ("info:1:2\npub:AAAA:1:4096:1600000000::\nuid:Jane%20Doe%20%3Cjane%40acme.example%3E:1600000000::\n"
             "uid:Jane%20Doe%20%3Cjd%40private.example%3E:1600000000::\npub:BBBB:1:4096:1600000000::\n"
             "uid:John%20Smith%20%3Cjohn%40x.example%3E:1600000000::\n")
    ctx = make_ctx(lambda r: httpx.Response(200, text=index), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    out = collect(PersonPGP(), "Jane Doe", ctx)
    emails = {f.value: f.data["confidence"] for f in out if isinstance(f, Finding)}
    assert emails == {"jane@acme.example": "high", "jd@private.example": "medium"}   # employer domain = high


def test_person_commits_emails_and_namesake_downgrade(make_ctx):
    from echoint.modules.discovery import PersonCommits

    def item(email, login, repo):
        return {"commit": {"author": {"name": "Jane Doe", "email": email, "date": "2025-03-01T00:00:00Z"}},
                "author": {"login": login}, "repository": {"full_name": repo}}

    one = {"items": [item("jane@acme.example", "janedoe", "acme/site"), item("1+jd@users.noreply.github.com", "janedoe", "acme/site")]}
    out = collect(PersonCommits(), "Jane Doe", make_ctx(lambda r: httpx.Response(200, json=one), target_type=TargetType.PERSON))
    assert [(f.value, f.data["confidence"]) for f in out if isinstance(f, Finding) and f.kind == "email"] == [("jane@acme.example", "medium")]
    assert any(isinstance(f, Finding) and f.value == "https://github.com/janedoe" for f in out)
    many = {"items": [item(f"jane{i}@x{i}.example", f"user{i}", f"r/{i}") for i in range(3)]}
    out = collect(PersonCommits(), "Jane Doe", make_ctx(lambda r: httpx.Response(200, json=many), target_type=TargetType.PERSON))
    assert {f.data["confidence"] for f in out if isinstance(f, Finding) and f.kind == "email"} == {"low"}


def test_person_emails_learns_the_company_format(make_ctx):
    from echoint.modules.person import PersonEmails

    def handler(req):
        if req.url.host == "api.xposedornot.com" and "jane.doe%40acme.example" in str(req.url):
            return httpx.Response(200, json={"breaches": [["Forum"]]})
        return httpx.Response(404)

    ctx = make_ctx(handler, target_type=TargetType.PERSON, dns=FakeResolver({("acme.example", "MX"): ["mx.acme.example"]}),
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    ctx.results.add(Finding("email", "max.mustermann@acme.example", "person-pages", {"role_address": True}))
    ctx.results.add(Finding("email", "info@acme.example", "person-pages", {"role_address": True}))
    mod = PersonEmails()
    out = collect(mod, "Jane Doe", ctx)
    verified = [f for f in out if isinstance(f, Finding) and f.kind == "email"]
    assert [(f.value, f.data["confidence"]) for f in verified] == [("jane.doe@acme.example", "high")]
    assert any("first.last format" in n for n in mod.notes)


def test_probable_address_when_nothing_verifies(make_ctx):
    from echoint.case import next_pivots
    from echoint.modules.person import PersonEmails
    from echoint.core.models import ScanReport

    ctx = make_ctx(lambda r: httpx.Response(404), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    ctx.results.add(Finding("email", "max.mustermann@acme.example", "person-pages", {"role_address": True}))
    out = collect(PersonEmails(), "Jane Doe", ctx)
    (probable,) = [f for f in out if isinstance(f, Finding) and f.kind == "email"]
    assert probable.value == "jane.doe@acme.example" and probable.data["probable"] and probable.data["confidence"] == "low"
    rep = ScanReport(target="Jane Doe", target_type=TargetType.PERSON)
    rep.results.add(probable)
    assert next_pivots(rep, set()) == []          # a guess is never pivoted automatically


def test_double_surname_is_a_namesake():
    from echoint.config import Config
    from echoint.core.models import ResultSet
    from echoint.modules.base import Context
    from echoint.modules.person import score

    ctx = Context(http=None, dns=None, config=Config(keys={}), options=ScanOptions(), results=ResultSet())
    assert score("Jane Doe-Smith", ctx, "Jane", "Doe")[0] == "low"
    assert score("Jane Doe, ACME", ctx, "Jane", "Doe")[0] == "medium"


def test_corroboration_by_name_and_employer(make_ctx):
    from echoint.modules.corroborate import AccountLinks

    pages = {"https://gravatar.example/janedoe": "<h1>Jane Doe</h1><p>Business Development at ACME</p>"}
    ctx = make_ctx(lambda r: page(pages.get(str(r.url), "")), target_type=TargetType.PERSON, main_target="Jane Doe",
                   options=ScanOptions(person=PersonHints(company="ACME GmbH")))
    acc = Finding("account", "https://gravatar.example/janedoe", "accounts", {"site": "Gravatar"})
    ctx.results.add(acc)
    out = collect(AccountLinks(), "Jane Doe", ctx)
    assert acc.data["confidence"] == "high" and "employer ACME GmbH" in acc.data["link_evidence"][0]
    assert any(isinstance(r, Relation) for r in out)


def test_same_photo_matching_is_image_copy_detection():
    import io

    import pytest

    PIL = pytest.importorskip("PIL.Image")
    from echoint.modules.corroborate import dhash, same_photo

    def png(img):
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()

    base = PIL.new("L", (64, 64))
    base.putdata([(x * 4) % 256 if y < 32 else 255 - (x * 4) % 256 for y in range(64) for x in range(64)])
    other = PIL.new("L", (64, 64))
    other.putdata([(y * 4) % 256 for y in range(64) for x in range(64)])
    known = [("sha-a", dhash(png(base)), "LinkedIn")]
    assert same_photo(("sha-b", dhash(png(base.resize((200, 200))))), known) == "LinkedIn"   # resized copy
    assert same_photo(("sha-c", dhash(png(other))), known) == ""                                 # different picture
    assert same_photo(("sha-a", None), known) == "LinkedIn"                                      # identical file
