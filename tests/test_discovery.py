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
    probable, *possible = [f for f in out if isinstance(f, Finding) and f.kind == "email"]
    assert probable.value == "jane.doe@acme.example" and probable.data["probable"] and probable.data["confidence"] == "low"
    assert probable.data["guess"] == "probable" and probable.data["rank"] == 1
    # the company's format first, then the most widespread others, all unverified
    assert [f.value for f in possible] == ["jdoe@acme.example", "jane@acme.example", "janedoe@acme.example",
                                           "j.doe@acme.example"]
    assert {(f.data["guess"], f.data["confidence"]) for f in possible} == {("possible", "low")}
    rels = [r for r in out if isinstance(r, Relation) and r.rel == "has_email"]
    assert len(rels) == 5 and {r.confidence for r in rels} == {"low"}
    assert all("unverified" in r.evidence[0] for r in rels)
    rep = ScanReport(target="Jane Doe", target_type=TargetType.PERSON)
    for f in [probable, *possible]:
        rep.results.add(f)
    assert next_pivots(rep, set()) == []          # a guess is never pivoted automatically


def test_possible_addresses_without_a_known_format(make_ctx):
    from echoint.modules.person import PersonEmails

    ctx = make_ctx(lambda r: httpx.Response(404), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    out = collect(PersonEmails(), "Jürgen Müller", ctx)
    guesses = [f for f in out if isinstance(f, Finding) and f.kind == "email"]
    assert [f.value for f in guesses] == ["juergen.mueller@acme.example", "jmueller@acme.example",
                                          "juergen@acme.example", "juergenmueller@acme.example",
                                          "j.mueller@acme.example"]
    assert all(f.data["guess"] == "possible" and not f.data["probable"] for f in guesses)
    assert all(f.data["context"].startswith("possible: ") for f in guesses)


def test_no_guesses_when_an_address_was_found_or_verified(make_ctx):
    from echoint.modules.person import PersonEmails

    ctx = make_ctx(lambda r: httpx.Response(404), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    ctx.results.add(Finding("email", "jdoe@acme.example", "person-pages", {"confidence": "high"}))
    mod = PersonEmails()
    out = collect(mod, "Jane Doe", ctx)
    assert not [f for f in out if isinstance(f, Finding) and f.kind == "email"]
    assert any("already found" in n for n in mod.notes)


def test_page_format_ranks_the_guesses(make_ctx):
    from echoint.modules.person import PersonEmails

    ctx = make_ctx(lambda r: httpx.Response(404), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    # shape alone says first.last, but names next to the addresses say surname-only: the names win
    ctx.results.add(Finding("email", "max.mustermann@acme.example", "person-pages", {"role_address": True}))
    ctx.results.add(Finding("info", "Address format at acme.example: last", "person-pages",
                            {"address_format": "last", "domain": "acme.example", "staff_addresses": 3}))
    mod = PersonEmails()
    out = collect(mod, "Jane Doe", ctx)
    first = next(f for f in out if isinstance(f, Finding) and f.kind == "email")
    assert first.value == "doe@acme.example" and first.data["guess"] == "probable"
    assert any("uses the last format (from names next to 3 staff address(es)" in n for n in mod.notes)


def test_person_pages_reads_the_address_format_but_keeps_no_staff_data(make_ctx):
    from echoint.modules.person import PersonPages

    team = ("<html><body><h1>Unser Team</h1><p>Jonas Meier · Geschäftsführer · meier@acme.example</p>"
            "<p>Lisa Weber, Vertrieb, weber@acme.example</p><p>Office Manager: office@acme.example</p>"
            "<p>Kontakt: info@acme.example</p></body></html>")

    def handler(req):
        return page(team) if req.url.host == "acme.example" else httpx.Response(404)

    ctx = make_ctx(handler, target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(domain="acme.example")))
    out = collect(PersonPages(), "Jane Doe", ctx)
    (fmt,) = [f for f in out if isinstance(f, Finding) and f.data.get("address_format")]
    assert fmt.data["address_format"] == "last" and fmt.data["staff_addresses"] == 2
    assert fmt.data["formats"] == {"last": 2}
    # the format is all that is kept: no colleague's name or address becomes a finding
    blob = repr([f.to_dict() if isinstance(f, Finding) else f.to_dict() for f in out])
    assert "meier@" not in blob and "Weber" not in blob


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
