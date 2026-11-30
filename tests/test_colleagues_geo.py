"""Colleagues of a person's employer (and staff of a company target), and OpenStreetMap locations."""

import asyncio
import json
from urllib.parse import parse_qs

import httpx

from conftest import collect
from echoint.core.models import Finding, Relation, ScanReport, TargetType
from echoint.modules.base import PersonHints, ScanOptions

SITE = ("<html><head><title>ACME GmbH</title></head><body><a href='/team'>Team</a> <a href='/impressum'>Impressum</a>"
        "<h2>Unser Team</h2><p>Jane Doe · Geschäftsführerin</p><p>Max Mustermann · Head of Sales</p>"
        "<p>Erika Musterfrau · Software Engineer</p><h2>Impressum</h2><p>ACME GmbH, Domplatz 1, 50667 Köln. "
        "Geschäftsführer: Jane Doe. Registergericht: Amtsgericht Köln HRB 12345. USt-IdNr. DE123456789</p>"
        "</body></html>")


def site(req):
    if req.url.host in ("acme.example", "www.acme.example"):
        return httpx.Response(200, text=SITE, headers={"content-type": "text/html"})
    return httpx.Response(404)


def findings(out, kind):
    return [f for f in out if isinstance(f, Finding) and f.kind == kind]


def relations(out, rel=None):
    return [r for r in out if isinstance(r, Relation) and (rel is None or r.rel == rel)]


# -- colleagues -------------------------------------------------------------------------------------

def test_colleagues_of_a_ceo_found_on_the_team_page(make_ctx):
    from echoint.modules.colleagues import Colleagues

    ctx = make_ctx(site, target_type=TargetType.PERSON)
    ctx.main_target = "Jane Doe"
    # person-pages found her on the employer's site
    ctx.results.add(Finding("organization", "ACME", "person-pages", {"domain": "acme.example"}))
    ctx.results.add_relation(Relation("person:Jane Doe", "works_at", "organization:ACME", "person-pages", "high",
                                      ["named on the organisation's website as Geschäftsführerin"],
                                      data={"role": "Geschäftsführerin"}))
    mod = Colleagues()
    out = collect(mod, "Jane Doe", ctx)
    staff = {f.value: f.data for f in findings(out, "person") if f.data.get("status")}
    assert {"Max Mustermann", "Erika Musterfrau"} <= set(staff)
    assert staff["Max Mustermann"]["colleague_of"] == "Jane Doe" and staff["Max Mustermann"]["status"] == "current"
    assert "colleague_of" not in staff.get("Jane Doe", {})            # she is not her own colleague
    # the imprint names the legal entity; staff are linked to it
    assert any(r.dst == "organization:ACME GmbH" for r in relations(out, "works_at"))
    (lead,) = relations(out, "leads")
    assert lead.src == "person:Jane Doe" and lead.dst == "organization:ACME GmbH" and "Geschäftsführer" in lead.data["role"]
    (info,) = [f for f in findings(out, "info") if f.data.get("staff_domains")]
    assert info.data["staff_domains"] == ["acme.example"] and info.data["current"] >= 2
    assert any("acme.example: works at ACME" in n for n in mod.notes)


def test_colleagues_need_a_known_employer(make_ctx):
    from echoint.modules.colleagues import Colleagues

    ctx = make_ctx(site, target_type=TargetType.PERSON)
    ctx.main_target = "Jane Doe"
    # a medium-confidence employer without a website, and a free-mail domain hint: nothing to list
    ctx.results.add_relation(Relation("person:Jane Doe", "works_at", "organization:Somewhere", "x", "low"))
    ctx.options = ScanOptions(person=PersonHints(domain="gmail.com"))
    mod = Colleagues()
    assert collect(mod, "Jane Doe", ctx) == [] and any("employer unknown" in n for n in mod.notes)


def test_staff_of_a_company_target_from_its_registered_website(make_ctx):
    from echoint.modules.colleagues import Colleagues

    ctx = make_ctx(site, target_type=TargetType.ORGANIZATION)
    ctx.main_target = "ACME GmbH"
    ctx.results.add_relation(Relation("organization:ACME GmbH", "has_domain", "domain:acme.example", "brreg", "high"))
    out = collect(Colleagues(), "ACME GmbH", ctx)
    staff = {f.value for f in findings(out, "person") if f.data.get("status")}
    assert {"Jane Doe", "Max Mustermann", "Erika Musterfrau"} <= staff
    assert not relations(out, "leads") and not any("colleague_of" in f.data for f in findings(out, "person"))


def test_investigate_does_not_list_the_same_staff_twice(monkeypatch, make_ctx):
    from echoint import case as case_mod

    seen = []

    async def fake_scan(value, t, ctx, observer=None):
        seen.append((t, value, list(ctx.options.exclude)))
        rep = ScanReport(target=value, target_type=t)
        if t is TargetType.ORGANIZATION:
            rep.results.add(Finding("info", "Staff of ACME", "colleagues", {"staff_domains": ["acme.example"]}))
            rep.results.add_relation(Relation("organization:ACME AS", "has_domain", "domain:acme.example", "brreg", "high"))
        rep.finished = rep.started + 1
        return rep

    monkeypatch.setattr(case_mod, "run_scan", fake_scan)
    asyncio.run(case_mod.investigate("ACME AS", TargetType.ORGANIZATION, lambda: make_ctx(None), depth=1))
    assert seen[1][:2] == (TargetType.DOMAIN, "acme.example") and {"employees", "org-profile"} <= set(seen[1][2])


# -- OpenStreetMap ----------------------------------------------------------------------------------

def test_osm_helpers():
    from echoint.core.geo import osm_url, parse_coords, precision_of

    assert parse_coords("52.52,13.405") == (52.52, 13.405) and parse_coords("x") is None and parse_coords("91,0") is None
    assert osm_url(52.52, 13.405, "address") == "https://www.openstreetmap.org/?mlat=52.520000&mlon=13.405000#map=18/52.52000/13.40500"
    assert osm_url(52.52, 13.405).endswith("#map=12/52.52000/13.40500")
    assert precision_of({"addresstype": "building"}) == "address" and precision_of({"addresstype": "city"}) == "city"


def nominatim(answers, log):
    def handler(req):
        if req.url.host != "nominatim.openstreetmap.org":
            return httpx.Response(404)
        q = parse_qs(req.url.query.decode())["q"][0]
        log.append((q, req.headers.get("user-agent")))
        hit = answers.get(q)
        return httpx.Response(200, json=[hit] if hit else [])
    return handler


def test_places_get_coordinates_and_map_links(make_ctx):
    from echoint.modules.geo import Geolocate

    answers = {
        "Domplatz 1, 50667 Köln, Germany": {"lat": "50.9413", "lon": "6.9583", "addresstype": "building",
                                            "display_name": "Domplatz 1, Köln", "osm_type": "node", "osm_id": 1},
        "Berlin": {"lat": "52.5200", "lon": "13.4050", "addresstype": "city", "display_name": "Berlin, Germany",
                   "osm_type": "relation", "osm_id": 62422},
        # a profile location that happens to match a building is still shown at city level
        "Hauptstraße 5, Hürth": {"lat": "50.87", "lon": "6.86", "addresstype": "house", "display_name": "x"},
    }
    log = []
    ctx = make_ctx(nominatim(answers, log), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(location="Berlin")))
    ctx.main_target = "Jane Doe"
    ctx.results.add(Finding("organization", "ACME GmbH", "fr-registre",
                            {"address": "Domplatz 1, 50667 Köln", "jurisdiction": "de", "context": "register"}))
    ctx.results.add(Finding("organization", "AIRBUS", "fr-registre", {"address": "2 ROND-POINT DEWOITINE 31700 BLAGNAC",
                                                                      "lat": "43.6246", "lon": "1.3835", "jurisdiction": "fr"}))
    ctx.results.add(Finding("location", "Hauptstraße 5, Hürth", "person-github", {"context": "GitHub profile"}))
    out = collect(Geolocate(), "Jane Doe", ctx)
    places = {f.value: f.data for f in findings(out, "location")}
    acme = places["Domplatz 1, 50667 Köln, Germany"]
    assert acme["precision"] == "address" and acme["osm_url"].endswith("#map=18/50.94130/6.95830")
    assert places["2 ROND-POINT DEWOITINE 31700 BLAGNAC, France"]["lat"] == 43.6246    # register coordinates
    assert places["Berlin"]["precision"] == "city" and places["Hauptstraße 5, Hürth"]["precision"] == "city"
    located = {(r.src, r.dst) for r in relations(out, "located_in")}
    assert ("organization:ACME GmbH", "location:Domplatz 1, 50667 Köln, Germany") in located
    assert ("person:Jane Doe", "location:Berlin") in located
    assert len(log) == 3 and all(ua.startswith("ECHOINT/") for _, ua in log)   # the French coordinates needed no lookup
    # cached: a second scan asks Nominatim nothing
    log.clear()
    collect(Geolocate(), "Jane Doe", ctx)
    assert log == []


def test_ip_geolocation_and_lookup_cap(make_ctx):
    from echoint.modules.geo import Geolocate

    log = []
    ctx = make_ctx(nominatim({}, log), target_type=TargetType.IP)
    ctx.main_target = "203.0.113.7"
    ctx.results.add(Finding("network", "AS64500 Example", "ipinfo", {"ip": "203.0.113.7", "city": "Frankfurt",
                                                                    "country": "DE", "location": "50.1109,8.6821"}))
    for i in range(15):
        ctx.results.add(Finding("location", f"Nowhere {i}", "x", {}))
    mod = Geolocate()
    out = collect(mod, "203.0.113.7", ctx)
    (ip_place,) = [f for f in findings(out, "location") if f.value == "Frankfurt, DE"]
    assert ip_place.data["osm_url"].startswith("https://www.openstreetmap.org/?mlat=50.110900")
    assert ("ip:203.0.113.7", "location:Frankfurt, DE") in {(r.src, r.dst) for r in relations(out)}
    assert len(log) == 12 and any("3 place(s) not geocoded" in n for n in mod.notes)


def test_identity_links_locations_to_the_map():
    from echoint.report.html import build_view

    r = ScanReport(target="Jane Doe", target_type=TargetType.PERSON, tool_version="t")
    r.results.add(Finding("location", "Berlin", "geolocate", {"osm_url": "https://www.openstreetmap.org/?mlat=52.5&mlon=13.4#map=12/52.5/13.4"}))
    r.results.add_relation(Relation("person:Jane Doe", "located_in", "location:Berlin", "geolocate", "high"))
    r.finished = r.started + 1
    ident = build_view(r)["identity"]
    assert ident["locations"] == ["Berlin"] and ident["maps"]["Berlin"].startswith("https://www.openstreetmap.org/")
    row = next(x for x in build_view(r)["findings"] if x["k"] == "location")
    assert row["u"].startswith("https://www.openstreetmap.org/")
    json.dumps(ident)
