import asyncio
import hashlib
import json

import httpx
import pytest

from conftest import FakeResolver, by_kind, collect
from echoint.core.models import Finding, Relation, TargetType
from echoint.core.names import (
    email_candidates,
    name_matches,
    parse_professional_title,
    profile_slugs,
    split_name,
    username_candidates,
)
from echoint.core.search import matches_site, web_search
from echoint.core.targets import detect, normalize
from echoint.modules.base import PersonHints, ScanOptions
from echoint.modules.person import (
    PersonEmails,
    PersonGitHub,
    PersonProfiles,
    PersonWayback,
    attribution,
    classify_profile,
    hint_in,
    homoglyph,
    rank_candidates,
    score,
)


def jr(data, status=200):
    return httpx.Response(status, content=json.dumps(data).encode(), headers={"content-type": "application/json"})


def opts(**hints) -> ScanOptions:
    return ScanOptions(person=PersonHints(**hints))


# --- names ------------------------------------------------------------------------------

def test_split_name_and_matching():
    assert split_name("Ludwig van Beethoven") == ("Ludwig", "van Beethoven", [])
    assert split_name("Jane Q. Doe") == ("Jane", "Doe", ["Q."])
    assert name_matches("Jürgen Müller - Engineer | LinkedIn", "Jürgen", "Müller")
    assert name_matches("juergen-mueller-4b2a", "Jürgen", "Müller")
    assert name_matches("JaneDoe on GitHub", "Jane", "Doe")
    assert not name_matches("Jane Smith", "Jane", "Doe")
    assert not name_matches("Janet Doer", "Jane", "Doe")


def test_candidates():
    users = username_candidates("Jane", "Doe")
    assert users[:4] == ["janedoe", "jane.doe", "jane_doe", "jane-doe"] and "jdoe" in users
    emails = dict(email_candidates("Jürgen", "Müller", "acme.de"))
    assert emails["juergen.mueller@acme.de"] == "first.last" and "jurgen.muller@acme.de" in emails
    slugs = profile_slugs("Jane", "Doe")
    assert "linkedin.com/in/jane-doe" in slugs["LinkedIn"] and "myspace.com/janedoe" in slugs["MySpace"]
    assert "plus.google.com/+JaneDoe" in slugs["Google+"]


@pytest.mark.parametrize("title,desc,expected", [
    ("Jane Doe - Head of Platform at ACME | LinkedIn", "", {"role": "Head of Platform", "employer": "ACME"}),
    ("Jane Doe - Senior Engineer - ACME Corp | LinkedIn", "", {"role": "Senior Engineer", "employer": "ACME Corp"}),
    ("Jane Doe – ACME | LinkedIn", "Berufserfahrung: ACME GmbH · Ausbildung: TU Berlin · Ort: Berlin",
     {"employer": "ACME GmbH", "education": "TU Berlin", "location": "Berlin"}),
])
def test_parse_professional_title(title, desc, expected):
    parsed = parse_professional_title(title, desc)
    for k, v in expected.items():
        assert parsed[k] == v


def test_detect_person():
    assert detect("Jane Doe") is TargetType.PERSON
    assert detect("Jürgen van der Berg") is TargetType.PERSON
    assert detect("jane.doe") is TargetType.USERNAME
    assert normalize("  Jane   Doe ", TargetType.PERSON) == "Jane Doe"


# --- scoring ----------------------------------------------------------------------------

def test_classify_profile_canonicalises():
    assert classify_profile("https://de.linkedin.com/in/Jane-Doe-4b2a/?trk=x") == (
        "LinkedIn", "Jane-Doe-4b2a", "https://www.linkedin.com/in/jane-doe-4b2a")
    assert classify_profile("https://twitter.com/JaneDoe")[2] == "https://x.com/janedoe"
    assert classify_profile("https://www.github.com/JaneDoe")[2] == "https://github.com/janedoe"
    assert classify_profile("https://www.facebook.com/groups/123") is None
    assert classify_profile("https://example.com/about") is None


def test_hint_matching_negation_and_impersonation(make_ctx):
    assert hint_in("Engineer at ACME Corp", "acme")
    assert not hint_in("Not ACME or Github", "ACME")
    assert not hint_in("acmeville", "acme")
    ctx = make_ctx(options=opts(company="Initech"))
    assert score("Jane Doe · @Initech · Austin", ctx, "Jane", "Doe")[0] == "high"
    assert score("Not Actually Jane Doe · Not Initech", ctx, "Jane", "Doe")[0] == "low"
    assert score("Jane Doe", ctx, "Jane", "Doe")[0] == "medium"
    assert score("Someone Else", ctx, "Jane", "Doe")[0] == "low"


def test_homoglyph_rank_and_attribution():
    assert homoglyph("janedoeIl", ["janedoell"]) and not homoglyph("janedoell", ["janedoell"])
    cands = [{"conf": "high", "reasons": [], "prominence": 4000}, {"conf": "high", "reasons": [], "prominence": 2},
             {"conf": "medium", "reasons": [], "prominence": 0}]
    rank_candidates(cands)
    assert [c["conf"] for c in cands] == ["high", "medium", "low"]
    tie = [{"conf": "high", "reasons": [], "prominence": 3}, {"conf": "high", "reasons": [], "prominence": 2}]
    rank_candidates(tie)
    assert [c["conf"] for c in tie] == ["medium", "medium"]
    assert attribution("high", []) == "high" and attribution("medium", []) == "low"
    assert attribution("medium", tie[0]["reasons"]) is None and attribution("low", []) is None


# --- modules ----------------------------------------------------------------------------

def test_person_github_ranks_official_over_impersonators(make_ctx):
    users = {
        "janedoe": {"login": "janedoe", "name": "Jane Doe", "company": "@ACME", "followers": 900,
                    "twitter_username": "JaneDoeX", "location": "Berlin"},
        "janedoeIl": {"login": "janedoeIl", "name": "Jane Doe", "company": "ACME", "followers": 1},
        "janedoe-fan": {"login": "janedoe-fan", "name": "Jane Doe (fan account)", "company": "ACME", "followers": 5},
        "jdoe77": {"login": "jdoe77", "name": "Jane Doe", "company": "Not ACME", "followers": 3},
    }

    def handler(req):
        if req.url.path == "/search/users":
            return jr({"total_count": 4, "items": [{"login": k} for k in users]})
        return jr(users[req.url.path.rsplit("/", 1)[-1]])

    ctx = make_ctx(handler, options=opts(company="ACME"), target_type=TargetType.PERSON, main_target="Jane Doe")
    out = collect(PersonGitHub(), "Jane Doe", ctx)
    conf = {f.value: f.data["confidence"] for f in by_kind(out, "account") if "github.com" in f.value}
    assert conf["https://github.com/janedoe"] == "high"
    assert conf["https://github.com/janedoe-fan"] == "low"   # parody marker
    assert conf["https://github.com/jdoe77"] == "low"        # company negated -> name only -> namesake
    rels = [r for r in out if isinstance(r, Relation)]
    works = [r for r in rels if r.rel == "works_at"]
    assert len(works) == 1 and works[0].evidence == ["GitHub profile https://github.com/janedoe"]
    assert any(r.rel == "same_as" and r.dst == "account:https://x.com/JaneDoeX" for r in rels)


def test_person_wayback_filters_namesakes_and_reads_headline(make_ctx):
    def handler(req):
        host, p = req.url.host, dict(req.url.params)
        if host == "web.archive.org" and req.url.path.startswith("/cdx"):
            url = p["url"]
            if url == "linkedin.com/in/jane-doe":
                return jr([["original", "timestamp"],
                           ["https://www.linkedin.com/in/jane-doe-aa11", "20200101000000"],
                           ["https://de.linkedin.com/in/jane-doe-bb22?trk=x", "20210101000000"]])
            if p.get("limit") == "-1":
                return jr([["timestamp", "original"], ["20240601000000", "https://www.linkedin.com/in/" + url.rsplit("/", 1)[-1]]])
            if url == "myspace.com/janedoe":
                return jr([["original", "timestamp"], ["http://www.myspace.com/janedoe", "20070101000000"],
                           ["http://www.myspace.com/janedoe", "20090101000000"]])
            return jr([])
        if "/web/" in req.url.path:
            if "jane-doe-aa11" in req.url.path:
                return httpx.Response(200, text="<title>Jane Doe - Data Scientist - ACME | LinkedIn</title>")
            if "jane-doe-bb22" in req.url.path:
                return httpx.Response(200, text="<title>Jane Doe - Baker - Bread Ltd | LinkedIn</title>")
            if "myspace" in req.url.path:
                return httpx.Response(200, text="<title>Jane Doe (janedoe) on Myspace</title>")
        return httpx.Response(404)

    ctx = make_ctx(handler, options=opts(company="ACME"), target_type=TargetType.PERSON, main_target="Jane Doe")
    out = collect(PersonWayback(), "Jane Doe", ctx)
    acc = {f.value: f for f in by_kind(out, "account")}
    assert acc["https://www.linkedin.com/in/jane-doe-aa11"].data["confidence"] == "high"
    assert acc["https://www.linkedin.com/in/jane-doe-bb22"].data["confidence"] == "low"
    assert acc["https://myspace.com/janedoe"].data["first_archived"] == "2007-01"
    works = [r for r in out if isinstance(r, Relation) and r.rel == "works_at"]
    assert [r.dst for r in works] == ["organization:ACME"]  # namesake's employer is not attributed


def test_person_emails_keeps_only_verified(make_ctx):
    hit = hashlib.md5(b"jane.doe@acme.com").hexdigest()

    def handler(req):
        if req.url.host == "gravatar.com":
            return jr({"entry": [{"id": 1}]}) if hit in req.url.path else httpx.Response(404)
        if req.url.host == "api.xposedornot.com":
            return jr({"breaches": [["X"]]}) if "jdoe%40acme.com" in str(req.url) or "jdoe@acme.com" in str(req.url) \
                else jr({"Error": "Not found"}, 404)
        return httpx.Response(404)

    dns = FakeResolver({("acme.com", "MX"): ["10 mx.acme.com"]})
    ctx = make_ctx(handler, dns=dns, options=opts(domain="acme.com"), target_type=TargetType.PERSON)
    out = collect(PersonEmails(), "Jane Doe", ctx)
    emails = {f.value: f for f in by_kind(out, "email")}
    assert set(emails) == {"jane.doe@acme.com", "jdoe@acme.com"}
    assert emails["jane.doe@acme.com"].data["verified_by"] == ["Gravatar profile"]
    assert len([r for r in out if isinstance(r, Relation) and r.rel == "has_email"]) == 2


def test_person_profiles_links_hints(make_ctx):
    ctx = make_ctx(lambda r: jr([]), options=opts(emails=["jane@acme.com"], usernames=["jd"],
                                                    profiles=["https://github.com/JaneDoe"]),
                   target_type=TargetType.PERSON)
    out = collect(PersonProfiles(), "Jane Doe", ctx)
    rels = {(r.rel, r.dst) for r in out if isinstance(r, Relation)}
    assert ("has_email", "email:jane@acme.com") in rels
    assert ("affiliated_with", "domain:acme.com") in rels
    assert ("has_username", "username:jd") in rels
    assert ("has_account", "account:https://github.com/janedoe") in rels


# --- pages / registers ------------------------------------------------------------------

def test_find_mentions_roles_redaction_and_no_colleagues():
    from echoint.core.pages import find_mentions, redact

    team = find_mentions("John Smith CEO & Geschäftsführung · Jane Doe · Geschäftsleiterin · Max Mustermann Entwickler",
                         "Jane", "Doe")
    assert team[0].role == "Geschäftsleiterin" and "John" not in team[0].context and "Max" not in team[0].context
    listing = find_mentions("Kontakt Jane Doe Musterstraße 12-14, 12345 Musterstadt +49 (0) 30 1234567 "
                            "info@acme.de https://www.acme.de/ more text", "Jane", "Doe")
    assert listing[0].domains == ["acme.de"] and listing[0].emails == ["info@acme.de"]
    assert "Musterstraße" not in listing[0].context and "1234567" not in listing[0].context
    imprint = find_mentions("Geschäftsführer: Jürgen Müller, Amtsgericht Köln", "Jürgen", "Müller")
    assert imprint[0].role == "Geschäftsführer"
    assert find_mentions("Jane Doe · Operativer Geschäftsleiter", "Jane", "Doe")[0].role == "Operativer Geschäftsleiter"
    assert "[phone]" in redact("call +49 221 1234567")


def test_find_photo_prefers_alt_then_card_image():
    from echoint.core.pages import find_photo

    page = ('<img src="/logo.svg" alt="ACME"><div class="card"><img data-src="/img/jane.jpg" alt="Portrait Jane Doe">'
            '<h3>Jane Doe</h3></div>')
    assert find_photo(page, "Jane", "Doe", "https://acme.example/team") == "https://acme.example/img/jane.jpg"
    card = '<div class="m"><img src="/a/max.png"><p>Max</p></div><div class="m"><img src="/a/j.webp"><p>Jane Doe</p></div>'
    assert find_photo(card, "Jane", "Doe", "https://acme.example/") == "https://acme.example/a/j.webp"
    assert find_photo('<img src="/icon.png"><p>Jane Doe</p>', "Jane", "Doe", "https://x.example/") is None


def test_avatars_module_embeds_images(make_ctx):
    from echoint.modules.avatars import Avatars

    png = b"\x89PNG\r\n\x1a\n" + b"0" * 64

    def handler(req):
        if req.url.host == "avatars.githubusercontent.com":
            assert req.url.params.get("s") == "160"
            return httpx.Response(200, content=png, headers={"content-type": "image/png"})
        return httpx.Response(200, content=b"<svg/>", headers={"content-type": "image/svg+xml"})

    ctx = make_ctx(handler, target_type=TargetType.PERSON)
    ctx.results.add(Finding("account", "https://github.com/janedoe", "t",
                            {"avatar": "https://avatars.githubusercontent.com/u/1?v=4", "confidence": "high"}))
    ctx.results.add(Finding("account", "https://evil.example/u", "t", {"avatar": "https://evil.example/a.svg"}))
    out = collect(Avatars(), "Jane Doe", ctx)
    assert len(out) == 1 and out[0].data["avatar_data"].startswith("data:image/png;base64,")


def test_linkedin_vanity():
    from echoint.modules.person import linkedin_vanity

    assert linkedin_vanity("https://www.linkedin.com/in/janedoe") == "janedoe"
    assert linkedin_vanity("https://www.linkedin.com/in/jane-doe-4b21a9") is None
    assert linkedin_vanity("https://www.linkedin.com/in/jdoe1987654") is None


def test_person_pages_reads_employer_site_and_provided_pages(make_ctx):
    from echoint.modules.person import PersonPages

    pages = {
        "https://acme.de/": '<html><head><meta property="og:site_name" content="ACME GmbH"></head><body>'
                            '<a href="/ueber-uns">Über uns</a><a href="https://other.example/team">x</a></body></html>',
        "https://acme.de/ueber-uns": "<body><div>Max Muster CEO</div><div>Jane Doe</div><div>Geschäftsleiterin</div>"
                                     "<p>jane.doe@acme.de</p></body>",
        "https://directory.example/acme": "<title>ACME | Directory</title><body>Contact Jane Doe Musterweg 1, "
                                          "12345 Stadt info@acme.de https://www.partner-firm.nl/ end</body>",
    }

    def handler(req):
        url = str(req.url).split("?", 1)[0]
        if url in pages:
            return httpx.Response(200, text=pages[url], headers={"content-type": "text/html"})
        if req.url.host == "registry.example":
            return httpx.Response(403, text="blocked")
        return httpx.Response(404)

    ctx = make_ctx(handler, options=opts(domain="acme.de", pages=["https://directory.example/acme",
                                                                   "https://registry.example/p/Jane-Doe"]),
                   target_type=TargetType.PERSON)
    out = collect(PersonPages(), "Jane Doe", ctx)
    rels = {(r.rel, r.dst): r for r in out if isinstance(r, Relation)}
    works = rels[("works_at", "organization:ACME GmbH")]
    assert works.confidence == "high" and works.data["role"] == "Geschäftsleiterin"
    assert ("has_email", "email:jane.doe@acme.de") in rels
    assert ("affiliated_with", "domain:partner-firm.nl") in rels
    assert rels[("mentioned_on", "url:https://registry.example/p/Jane-Doe")].confidence == "high"
    blocked = [f for f in by_kind(out, "url") if "registry.example" in f.value][0]
    assert "not readable automatically" in blocked.data["note"]
    role_addr = [f for f in by_kind(out, "email") if f.value == "info@acme.de"][0]
    assert role_addr.data["role_address"] is True  # organisation contact, not the person's address


def test_person_pages_missing_provided_page_is_no_evidence(make_ctx):
    from echoint.modules.person import PersonPages

    ctx = make_ctx(lambda req: httpx.Response(404), options=opts(pages=["https://directory.example/gone"]),
                   target_type=TargetType.PERSON)
    mod = PersonPages()
    out = collect(mod, "Jane Doe", ctx)
    assert not any("directory.example/gone" in getattr(x, "value", getattr(x, "dst", "")) for x in out)
    assert any("page not found, not used as evidence" in n for n in mod.notes)


def test_person_officers_opencorporates(make_ctx):
    from echoint.modules.person import PersonOfficers

    payload = {"results": {"officers": [
        {"officer": {"name": "JANE DOE", "position": "Geschäftsführer", "start_date": "2019-04-01",
                     "company": {"name": "ACME GmbH", "jurisdiction_code": "de"}}},
        {"officer": {"name": "JOHN SMITH", "company": {"name": "Other Ltd"}}}]}}
    ctx = make_ctx(lambda r: jr(payload), keys={"opencorporates": "t"}, options=opts(company="ACME"),
                   target_type=TargetType.PERSON)
    out = collect(PersonOfficers(), "Jane Doe", ctx)
    (rel,) = [r for r in out if isinstance(r, Relation)]
    assert rel.rel == "officer_of" and rel.dst == "organization:ACME GmbH" and rel.confidence == "high"


def test_searxng_provider(make_ctx):
    from echoint.config import Config

    ctx = make_ctx(lambda r: jr({"results": [{"title": "Jane Doe - ACME | LinkedIn",
                                              "url": "https://www.linkedin.com/in/jane-doe", "content": "x"}]}))
    ctx.config = Config(settings={"searxng_url": "http://127.0.0.1:8888"})
    results, _ = asyncio.run(web_search(ctx, '"Jane Doe" site:linkedin.com/in'))
    assert results and results[0].engine == "searxng"


# --- search -----------------------------------------------------------------------------

def test_web_search_filters_sites_and_poison(make_ctx):
    def handler(req):
        if req.url.host == "api.search.brave.com":
            return jr({"web": {"results": [
                {"title": "Jane Doe - ACME | LinkedIn", "url": "https://www.linkedin.com/in/jane-doe", "description": ""},
                {"title": "Unrelated", "url": "https://spam.example/x", "description": "casino"}]}})
        if req.url.host == "www.bing.com":
            return httpx.Response(200, text='<li class="b_algo"><h2><a href="https://junk.example/">Junk</a></h2></li>')
        return httpx.Response(404)

    ctx = make_ctx(handler, keys={"brave": "k"})
    results, problems = asyncio.run(web_search(ctx, '"Jane Doe" site:linkedin.com/in'))
    assert [r.url for r in results] == ["https://www.linkedin.com/in/jane-doe"] and not problems
    ctx2 = make_ctx(handler)
    results, problems = asyncio.run(web_search(ctx2, '"Jane Doe" site:linkedin.com/in', allow_scrape=True))
    assert results == [] and any("irrelevant" in p for p in problems)
    assert matches_site("https://de.linkedin.com/in/x", "linkedin.com/in")
    assert not matches_site("https://linkedin.com/company/x", "linkedin.com/in")
