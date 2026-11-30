"""National company registers: routing by country, the Handelsregister portal flow and SI extract, France,
Norway, Finland, Czech Republic, Zefix (SOGC notices), OpenCorporates, the budget and company targets."""

import json
import time
from urllib.parse import parse_qs

import httpx

from conftest import collect
from echoint.core.models import Finding, Relation, TargetType
from echoint.modules.base import PersonHints, ScanOptions

CTX = dict(target_type=TargetType.ORGANIZATION)


def org_ctx(make_ctx, handler, name, **options):
    ctx = make_ctx(handler, options=ScanOptions(**options), **CTX)
    ctx.main_target = name
    return ctx


def findings(out, kind):
    return [f for f in out if isinstance(f, Finding) and f.kind == kind]


def relations(out, rel=None):
    return [r for r in out if isinstance(r, Relation) and (rel is None or r.rel == rel)]


def no_private_data(out, *secrets):
    blob = json.dumps([o.to_dict() for o in out], ensure_ascii=False)
    for s in secrets:
        assert s not in blob, s


# -- routing ------------------------------------------------------------------------------------------

def test_company_names_match_across_spellings():
    from echoint.modules.registers import core_name, form_jurisdictions, matches_company

    assert matches_company("Siemens Aktiengesellschaft", "SIEMENS AG")
    assert matches_company("AIRBUS", "Airbus SAS")                     # the register leaves the form out
    assert matches_company("Škoda Auto a.s.", "SKODA AUTO a.s.")
    assert not matches_company("ACME GmbH", "ACME AG")                 # two forms = two companies
    assert not matches_company("ACME Digital GmbH", "ACME GmbH")
    assert core_name("ACME Digital GmbH & Co. KG") == "ACME Digital"
    assert form_jurisdictions("ACME GmbH") == {"de", "at", "ch"}
    assert form_jurisdictions("Example AS") == {"no"} and form_jurisdictions("Example Oyj") == {"fi"}
    assert form_jurisdictions("Example s.r.o.") == {"cz", "sk"} and form_jurisdictions("Example SAS") == {"fr"}


def test_companies_are_routed_to_their_countries(make_ctx):
    from echoint.modules.registers import companies, companies_in

    ctx = org_ctx(make_ctx, None, "ACME GmbH")
    assert [c.name for c in companies_in(ctx, "de")] == ["ACME GmbH"] and companies_in(ctx, "fr") == []
    # --country wins over the legal form
    ctx = org_ctx(make_ctx, None, "ACME GmbH", country="ch")
    assert companies_in(ctx, "de") == [] and [c.name for c in companies_in(ctx, "ch")] == ["ACME GmbH"]
    # a domain scan: the imprint states the register entry and the VAT ID
    ctx = make_ctx(None, target_type=TargetType.DOMAIN)
    ctx.main_target = "acme.example"
    ctx.results.add(Finding("organization", "ACME Digital GmbH", "org-profile", {
        "legal_name": "ACME Digital GmbH", "register_court": "Amtsgericht Köln", "register_number": "HRB 12345",
        "jurisdiction": "de", "vat": "DE123456789"}))
    (c,) = companies(ctx)
    assert (c.register_court, c.register_number, c.vat) == ("Amtsgericht Köln", "HRB 12345", "DE123456789")
    assert companies_in(ctx, "de") == [c] and companies_in(ctx, "fr") == []
    # no legal form, no statement: the TLD decides
    ctx = make_ctx(None, target_type=TargetType.DOMAIN, options=ScanOptions(org_name="Example Partner"))
    ctx.main_target = "example.no"
    assert [x.name for x in companies_in(ctx, "no")] == ["Example Partner"]


def test_company_target_and_cli():
    from echoint.cli import _resolve_target, build_parser
    from echoint.core.engine import modules_for
    from echoint.core.targets import normalize

    args = build_parser().parse_args(["company", "ACME", "Digital", "GmbH", "--country", "DE"])
    assert _resolve_target(args) == (TargetType.ORGANIZATION, "ACME Digital GmbH") and args.country == "de"
    assert normalize("  Example   B.V. ", TargetType.ORGANIZATION) == "Example B.V."
    names = {m.name for m in modules_for(TargetType.ORGANIZATION)}
    assert {"handelsregister", "fr-registre", "brreg", "prh", "ares", "zefix", "opencorporates", "gleif",
            "companies-house-company", "kvk"} <= names
    assert not names & {"org-profile", "employees", "subdomains-crtsh", "person-web"}


def test_investigate_follows_the_registered_website():
    from echoint.case import next_pivots
    from echoint.core.models import ScanReport

    rep = ScanReport(target="Example ASA", target_type=TargetType.ORGANIZATION)
    rep.results.add_relation(Relation("organization:Example ASA", "has_domain", "domain:example.no", "brreg", "high"))
    rep.results.add_relation(Relation("organization:Example ASA", "has_domain", "domain:guess.example", "x", "low"))
    assert next_pivots(rep, set()) == [(TargetType.DOMAIN, "example.no", "website named in the company register")]


def test_company_scans_skip_other_countries_and_honour_sources(make_ctx):
    from echoint.core.engine import select_modules

    ctx = org_ctx(make_ctx, None, "ACME GmbH")
    run, skipped = select_modules(TargetType.ORGANIZATION, ctx)
    why = {s.name: s.error for s in skipped}
    assert "handelsregister" in {m.name for m in run} and "gleif" in {m.name for m in run}
    assert why["fr-registre"].startswith("not a FR company") and "AT, CH, DE" in why["brreg"]
    # for a company target the registers are the collectors: -s picks exactly them
    ctx = org_ctx(make_ctx, None, "Example ASA", sources=["brreg"])
    run, _ = select_modules(TargetType.ORGANIZATION, ctx)
    assert [m.name for m in run] == ["brreg"]


# -- budget -------------------------------------------------------------------------------------------

def test_hourly_budget_is_shared_across_scans(tmp_path):
    from echoint.core.budget import HourlyBudget

    a = HourlyBudget("portal", 5, tmp_path)
    assert a.take(3) and a.remaining() == 2
    b = HourlyBudget("portal", 5, tmp_path)          # another scan, same hour
    assert b.remaining() == 2 and not b.take(3) and b.take(2) and b.remaining() == 0
    assert b.free_at() > time.time() + 3500
    # an hour later the slots are free again
    (tmp_path / "budget-portal.json").write_text(json.dumps([time.time() - 3700] * 5))
    assert HourlyBudget("portal", 5, tmp_path).remaining() == 5


# -- Handelsregister ----------------------------------------------------------------------------------

HOME = """<html><body><form id="naviForm" name="naviForm" method="post" action="/rp_web/welcome.xhtml;jsessionid=X">
<input type="hidden" name="naviForm" value="naviForm"><input type="hidden" name="javax.faces.ViewState" value="v1">
</form></body></html>"""

SEARCH = """<html><body><form id="form" name="form" method="post" action="/rp_web/erweitertesuche/welcome.xhtml">
<input type="hidden" name="form" value="form"><input type="hidden" name="javax.faces.ViewState" value="v2">
<textarea name="form:schlagwoerter"></textarea>
<input type="radio" name="form:schlagwortOptionen" value="1" checked="checked"><input type="radio" name="form:schlagwortOptionen" value="3">
<select name="form:registerArt_input"><option value="">alle</option><option value="HRB">HRB</option></select>
<input type="text" name="form:registerNummer" value="">
<select name="form:registergericht_input"><option value="">alle</option><option value="R3306">Köln</option>
<option value="F1103">Berlin (Charlottenburg)</option><option value="D2601">München</option></select>
<button id="form:btnSuche" name="form:btnSuche" type="submit">Suchen</button>
<button id="form:loeschen" name="form:loeschen" type="submit">Löschen</button></form></body></html>"""


def results_page(rows):
    out = ['<html><body><form id="ergebnissForm" name="ergebnissForm" method="post" '
           'action="/rp_web/sucheErgebnisse/welcome.xhtml?cid=1">'
           '<input type="hidden" name="ergebnissForm" value="ergebnissForm">'
           '<input type="hidden" name="javax.faces.ViewState" value="v3"><table role="grid"><tbody>']
    for i, (state, court, name, seat, status) in enumerate(rows):
        links = "".join(
            f'<a id="ergebnissForm:selectedSuchErgebnisFormTable:{i}:j_idt230:{n}:fade_" href="#" '
            f'class="ui-commandlink" onclick="PrimeFaces.addSubmitParam(\'ergebnissForm\',{{}});return false;">'
            f'<span id="x{n}" class="underlinedText">{label}</span></a>'
            for n, label in enumerate(["AD", "CD", "HD", "DK", "UT", "VÖ", "SI"]))
        out.append(
            f'<tr data-ri="{i}" class="ui-widget-content"><td colspan="9"><table class="ui-panelgrid"><tbody>'
            f'<tr><td class="ui-panelgrid-cell fontTableNameSize" colspan="5">{state}  <span class="fontWeightBold">'
            f' {court}  </span></td></tr><tr><td class="ui-panelgrid-cell" colspan="5">'
            f'<span class="marginLeft20">{name}</span></td><td class="ui-panelgrid-cell sitzSuchErgebnisse">'
            f'<span class="verticalText ">{seat}</span></td><td class="ui-panelgrid-cell">'
            f'<span class="verticalText">{status}</span></td><td><div class="linksPanel">{links}</div></td></tr>'
            f'</tbody></table></td></tr>')
    out.append("</tbody></table></form></body></html>")
    return "".join(out)


# the layout of a real extract (Handelsregister, 2026): the company and the court are participants too,
# capital sits beside the base data, Prokuristen are representatives whose power reads "Prokura ..."
def _part(num, code, inner):
    return (f"<tns:beteiligung><tns:rolle><tns:rollennummer>{num}</tns:rollennummer><tns:rollenbezeichnung>"
            f"<code>{code}</code></tns:rollenbezeichnung><tns:nr>{num}</tns:nr></tns:rolle><tns:beteiligter>"
            f"<tns:beteiligtennummer>{num}</tns:beteiligtennummer><tns:auswahl_beteiligter>{inner}"
            f"</tns:auswahl_beteiligter></tns:beteiligter></tns:beteiligung>")


def _person(first, last, extra=""):
    return (f"<tns:natuerlichePerson><tns:vollerName><tns:vorname>{first}</tns:vorname><tns:nachname>{last}"
            f"</tns:nachname></tns:vollerName>{extra}</tns:natuerlichePerson>")


def _org(name, extra=""):
    return (f"<tns:organisation><tns:bezeichnung><tns:bezeichnung.aktuell>{name}</tns:bezeichnung.aktuell>"
            f"</tns:bezeichnung>{extra}</tns:organisation>")


def _power(num, text):
    return (f"<tns:vertretungsberechtigte><tns:ref.rollennummer>{num}</tns:ref.rollennummer><tns:besondereVertretungs"
            f"regelung><tns:auswahl_vertretungsbefugnis><tns:vertretungsbefugnisFreitext>{text}</tns:vertretungsbefugnis"
            f"Freitext></tns:auswahl_vertretungsbefugnis></tns:besondereVertretungsregelung></tns:vertretungsberechtigte>")


SI = ('<?xml version="1.0" encoding="UTF-8"?><tns:nachricht.reg.0400003 xmlns:tns="http://www.xjustiz.de">'
      "<tns:grunddaten><tns:verfahrensdaten>"
      + _part(1, "287", _org("ACME Digital GmbH &amp; Co. KG", "<tns:angabenZurRechtsform><tns:rechtsform><code>112211</code>"
                             "</tns:rechtsform></tns:angabenZurRechtsform><tns:sitz><tns:ort>Köln</tns:ort></tns:sitz>"
                             "<tns:registereintragung><tns:registernummer>HRA 12345</tns:registernummer>"
                             "</tns:registereintragung>"))
      + _part(2, "288", _org("Amtsgericht Köln"))
      + _part(3, "252", _org("ACME Verwaltungs GmbH"))
      + _part(4, "086", _person("Jane Marie", "Doe", "<tns:geburt><tns:geburtsdatum>1980-04-01</tns:geburtsdatum>"
                                "</tns:geburt><tns:anschrift><tns:strasse>Hauptstraße</tns:strasse><tns:ort>Hürth"
                                "</tns:ort></tns:anschrift>"))
      + _part(5, "999", _person("Max", "Mustermann"))
      + _part(6, "998", _person("Erika", "Unknown"))
      + "</tns:verfahrensdaten></tns:grunddaten><tns:fachdatenRegister><tns:betroffenerRechtstraeger>"
      "<tns:ref.rollennummer>1</tns:ref.rollennummer></tns:betroffenerRechtstraeger><tns:basisdatenRegister>"
      "<tns:gruendungsmetadaten><tns:gruendungsdatum>2015-03-01</tns:gruendungsdatum></tns:gruendungsmetadaten>"
      "<tns:vertretung>" + _power(3, "einzelvertretungsberechtigt") + _power(4, "mit der Befugnis Rechtsgeschäfte "
      "als Vertreter Dritter abzuschließen") + _power(5, "Prokura gemeinsam mit einem Geschäftsführer") +
      "</tns:vertretung><tns:gegenstand>Entwicklung und Vertrieb von Software.</tns:gegenstand>"
      "</tns:basisdatenRegister><tns:auswahl_zusatzangaben><tns:kapitalgesellschaft><tns:kapital><tns:hoehe>"
      "<tns:zahl>25000.00</tns:zahl><tns:auswahl_waehrung><tns:waehrung><code>EUR</code></tns:waehrung>"
      "</tns:auswahl_waehrung></tns:hoehe></tns:kapital></tns:kapitalgesellschaft></tns:auswahl_zusatzangaben>"
      "</tns:fachdatenRegister></tns:nachricht.reg.0400003>")

ERROR_PAGE = ("<html><head><title>Registerportal | Fehler</title></head><body>Fehler Der Abruf für dieses Dokument "
              "ist zur Zeit nicht möglich. Bitte versuchen Sie es später noch einmal. Errorcode: A 450</body></html>")


def portal(si_body=SI, rows=None, log=None):
    rows = rows or [("Nordrhein-Westfalen", "Amtsgericht Köln HRB 12345", "ACME Digital GmbH", "Köln", "aktuell")]

    def handler(req):
        if log is not None:
            log.append((req.method, req.url.path,
                        parse_qs(req.content.decode(), keep_blank_values=True) if req.content else {}))
        path = req.url.path
        if req.method == "GET" and path in ("/", "/rp_web/welcome.xhtml"):
            return httpx.Response(200, text=HOME, headers={"content-type": "text/html"})
        if req.method == "POST" and path.startswith("/rp_web/welcome.xhtml"):
            return httpx.Response(200, text=SEARCH, headers={"content-type": "text/html"})
        if path.startswith("/rp_web/erweitertesuche"):
            return httpx.Response(200, text=results_page(rows), headers={"content-type": "text/html"})
        if path.startswith("/rp_web/sucheErgebnisse"):
            if si_body.startswith("<?xml"):
                return httpx.Response(200, content=si_body.encode(), headers={"content-type": "APPLICATION/OCTET-STREAM"})
            return httpx.Response(200, text=si_body, headers={"content-type": "text/html"})
        return httpx.Response(404)
    return handler


def test_si_extract_keeps_names_and_roles_only():
    from echoint.core.handelsregister import parse_si

    si = parse_si(SI.encode())
    assert (si["name"], si["legal_form"], si["seat"], si["register_number"], si["founded"], si["capital"]) == (
        "ACME Digital GmbH & Co. KG", "GmbH & Co. KG", "Köln", "HRA 12345", "2015-03-01", "25000.00 EUR")
    assert si["purpose"].startswith("Entwicklung")
    # the court and an unknown code are no officers; a Prokurist is a representative with "Prokura"
    assert si["officers"] == [
        {"name": "ACME Verwaltungs GmbH", "role": "Persönlich haftende(r) Gesellschafter(in)", "kind": "organization",
         "represents": True},
        {"name": "Jane Doe", "role": "Geschäftsführer(in)", "kind": "person", "represents": True},
        {"name": "Max Mustermann", "role": "Prokurist(in)", "kind": "person", "represents": True}]
    assert "1980" not in json.dumps(si) and "Hürth" not in json.dumps(si)


def test_handelsregister_lookup_by_register_number(make_ctx):
    from echoint.core.budget import HourlyBudget, state_dir
    from echoint.modules.registers_intl import Handelsregister

    log = []
    ctx = make_ctx(portal(log=log), target_type=TargetType.DOMAIN)
    ctx.main_target = "acme.example"
    ctx.results.add(Finding("organization", "ACME Digital GmbH", "org-profile", {
        "legal_name": "ACME Digital GmbH", "register_court": "Amtsgericht Köln", "register_number": "HRB 12345",
        "jurisdiction": "de"}))
    out = collect(Handelsregister(), "acme.example", ctx)
    search = next(body for method, path, body in log if path.startswith("/rp_web/erweitertesuche"))
    assert search["form:registerNummer"] == ["12345"] and search["form:registerArt_input"] == ["HRB"]
    assert search["form:registergericht_input"] == ["R3306"] and "form:btnSuche" in search
    si_post = next(body for method, path, body in log if path.startswith("/rp_web/sucheErgebnisse"))
    assert any(k.endswith(":6:fade_") for k in si_post)        # the SI link of row 0 was clicked
    org = next(f for f in findings(out, "organization") if f.data.get("register"))
    assert org.data["register"] == "Amtsgericht Köln HRB 12345" and org.data["company_status"] == "active"
    assert ("registration:Amtsgericht Köln HRB 12345") in {r.dst for r in relations(out, "registered_as")}
    people = {f.value: f.data for f in findings(out, "person")}
    assert people["Jane Doe"]["role"] == "Geschäftsführer(in)" and people["Jane Doe"]["status"] == "current"
    assert people["Max Mustermann"]["role"] == "Prokurist(in)" and "Erika Unknown" not in people
    assert {r.src for r in relations(out, "officer_of")} == {"person:Jane Doe", "person:Max Mustermann",
                                                              "organization:ACME Verwaltungs GmbH"}
    assert "organization:Amtsgericht Köln" not in {r.src for r in relations(out)}
    assert next(f for f in findings(out, "organization") if f.data.get("capital")).data["legal_form"] == "GmbH & Co. KG"
    no_private_data(out, "1980-04-01", "Hürth")
    assert len(log) == 4 and HourlyBudget("handelsregister", 30, state_dir()).remaining() == 26


def test_handelsregister_name_search_and_unavailable_extract(make_ctx):
    from echoint.modules.registers_intl import Handelsregister

    rows = [("Bayern", "Amtsgericht München HRB 1", "ACME Holding GmbH", "München", "aktuell"),
            ("Nordrhein-Westfalen", "Amtsgericht Köln HRB 12345", "ACME GmbH", "Köln", "aktuell")]
    log = []
    ctx = org_ctx(make_ctx, portal(si_body=ERROR_PAGE, rows=rows, log=log), "ACME GmbH")
    mod = Handelsregister()
    out = collect(mod, "ACME GmbH", ctx)
    search = next(body for method, path, body in log if path.startswith("/rp_web/erweitertesuche"))
    assert search["form:schlagwoerter"] == ["ACME"]             # the name without its legal form
    (org,) = [f for f in findings(out, "organization") if f.data.get("register")]
    assert org.value == "ACME GmbH" and org.data["register_number"] == "HRB 12345"
    assert any("structured extract (SI) not available" in n and "A 450" in n for n in mod.notes)
    assert not findings(out, "person")


def test_handelsregister_respects_the_hourly_budget(make_ctx):
    from echoint.core.budget import HourlyBudget, state_dir
    from echoint.modules.registers_intl import Handelsregister

    HourlyBudget("handelsregister", 30, state_dir()).take(28)   # earlier scans this hour
    log = []
    mod = Handelsregister()
    out = collect(mod, "ACME GmbH", org_ctx(make_ctx, portal(log=log), "ACME GmbH"))
    assert out == [] and log == []
    assert any("hourly budget of 30 requests used up" in n for n in mod.notes)


def test_handelsregister_stops_on_a_portal_block(make_ctx):
    from echoint.modules.registers_intl import Handelsregister

    def handler(req):
        if req.url.path.startswith("/rp_web/erweitertesuche"):
            return httpx.Response(200, text=ERROR_PAGE.replace("Der Abruf für dieses Dokument", "Die Suche"))
        return portal()(req)

    mod = Handelsregister()
    out = collect(mod, "ACME GmbH", org_ctx(make_ctx, handler, "ACME GmbH"))
    assert out == [] and any("portal:" in n and "A 450" in n for n in mod.notes)


# -- France -------------------------------------------------------------------------------------------

FR_HIT = {"siren": "123456789", "nom_complet": "ACME FRANCE", "nom_raison_sociale": "ACME FRANCE",
          "etat_administratif": "A", "date_creation": "2010-01-05", "date_fermeture": None,
          "nature_juridique": "5710", "activite_principale": "62.01Z",
          "siege": {"libelle_commune": "LYON", "adresse": "1 RUE X 69001 LYON"},
          "dirigeants": [
              {"nom": "DUPONT", "prenoms": "MARIE CLAIRE", "annee_de_naissance": "1975", "date_de_naissance": "1975-03",
               "qualite": "Président de SAS", "type_dirigeant": "personne physique"},
              {"siren": "987654321", "denomination": "AUDIT CONSEIL", "qualite": "Commissaire aux comptes titulaire",
               "type_dirigeant": "personne morale"}]}


def test_france_company_and_officers(make_ctx):
    from echoint.modules.registers_intl import FranceRegistre

    seen = []

    def handler(req):
        seen.append(dict(req.url.params))
        return httpx.Response(200, json={"results": [FR_HIT], "total_results": 1})

    out = collect(FranceRegistre(), "Acme France SAS", org_ctx(make_ctx, handler, "Acme France SAS"))
    assert seen[0]["q"] == "Acme France"
    (org,) = [f for f in findings(out, "organization") if f.value == "Acme France SAS"]
    assert org.data["register"] == "SIREN 123456789" and org.data["company_status"] == "active"
    assert org.data["city"] == "LYON" and org.data["incorporated"] == "2010-01-05"
    (p,) = findings(out, "person")
    assert p.value == "Marie Dupont" and p.data["role"] == "Président de SAS"
    assert any(r.src == "organization:AUDIT CONSEIL" for r in relations(out, "officer_of"))
    no_private_data(out, "1975")


def test_france_person_search_flags_namesakes(make_ctx):
    from echoint.modules.registers_intl import FranceRegistrePerson

    def hit(siren, name, year):
        return {"siren": siren, "nom_complet": name, "etat_administratif": "A", "dirigeants": [
            {"nom": "DUPONT", "prenoms": "MARIE", "annee_de_naissance": year, "qualite": "Gérant",
             "type_dirigeant": "personne physique"}]}

    data = {"results": [hit("1", "ACME FRANCE", "1975"), hit("2", "BOULANGERIE X", "1990")], "total_results": 2}
    ctx = make_ctx(lambda r: httpx.Response(200, json=data), target_type=TargetType.PERSON,
                   options=ScanOptions(person=PersonHints(company="Acme France")))
    mod = FranceRegistrePerson()
    out = collect(mod, "Marie Dupont", ctx)
    confs = {r.dst: r.confidence for r in relations(out, "officer_of")}
    assert confs == {"organization:ACME FRANCE": "high", "organization:BOULANGERIE X": "low"}
    assert any("2 different people" in n for n in mod.notes)
    no_private_data(out, "1975", "1990")


# -- Norway -------------------------------------------------------------------------------------------

def test_norway_unit_roles_and_website(make_ctx):
    from echoint.modules.registers_intl import Brreg

    unit = {"organisasjonsnummer": "999888777", "navn": "EXAMPLE ASA", "organisasjonsform": {"beskrivelse": "Allmennaksjeselskap"},
            "stiftelsesdato": "1972-09-18", "registreringsdatoEnhetsregisteret": "1995-03-12", "hjemmeside": "www.example.no",
            "forretningsadresse": {"poststed": "STAVANGER", "adresse": ["Eksempelveien 1"]}, "konkurs": False,
            "kapital": {"belop": 1000.0, "valuta": "NOK"},
            "historiskeNavn": [{"navn": "OLD EXAMPLE ASA", "fraDato": "1995-03-12 16:23:00", "tilDato": "2001-05-11 08:32:09"}]}
    roles = {"rollegrupper": [{"type": {"beskrivelse": "Styre"}, "sistEndret": "2026-09-04", "roller": [
        {"type": {"beskrivelse": "Styrets leder"}, "avregistrert": False,
         "person": {"fodselsdato": "1970-01-01", "navn": {"fornavn": "Kari", "etternavn": "Nordmann"}, "erDoed": False}},
        {"type": {"beskrivelse": "Styremedlem"}, "avregistrert": True,
         "person": {"fodselsdato": "1971-02-02", "navn": {"fornavn": "Ola", "etternavn": "Nordmann"}, "erDoed": False}},
        {"type": {"beskrivelse": "Revisor"}, "enhet": {"organisasjonsnummer": "1", "navn": ["REVISJON AS"]}}]}]}

    def handler(req):
        if req.url.path.endswith("/roller"):
            return httpx.Response(200, json=roles)
        return httpx.Response(200, json={"_embedded": {"enheter": [unit]}})

    out = collect(Brreg(), "Example ASA", org_ctx(make_ctx, handler, "Example ASA"))
    org = next(f for f in findings(out, "organization") if f.value == "Example ASA")
    assert org.data["register"] == "Enhetsregisteret 999888777" and org.data["capital"] == "1000.0 NOK"
    assert org.data["former_names"] == [{"name": "OLD EXAMPLE ASA", "from": "1995-03-12", "to": "2001-05-11"}]
    assert ("domain:example.no") in {r.dst for r in relations(out, "has_domain")}
    people = {f.value: f.data["status"] for f in findings(out, "person")}
    assert people == {"Kari Nordmann": "current", "Ola Nordmann": "former"}
    assert {r.src for r in relations(out, "worked_at")} == {"person:Ola Nordmann"}
    assert any(r.src == "organization:REVISJON AS" for r in relations(out, "officer_of"))
    no_private_data(out, "1970-01-01")
    # a company's registered address is kept (for the map); a sole proprietor's is their home: city only
    assert org.data["address"] == "Eksempelveien 1, STAVANGER"
    unit["organisasjonsform"] = {"kode": "ENK", "beskrivelse": "Enkeltpersonforetak"}
    out = collect(Brreg(), "Example ASA", org_ctx(make_ctx, handler, "Example ASA"))
    org = next(f for f in findings(out, "organization") if f.value == "Example ASA")
    assert "address" not in org.data and org.data["city"] == "STAVANGER"


# -- Finland ------------------------------------------------------------------------------------------

def test_finland_names_over_time(make_ctx):
    from echoint.modules.registers_intl import Prh

    company = {"businessId": {"value": "1234567-8", "registrationDate": "1978-03-15"},
               "names": [{"name": "Example Oyj", "type": "1", "registrationDate": "1997-09-01"},
                         {"name": "Oy Example Ab", "type": "1", "registrationDate": "1966-06-10", "endDate": "1997-08-31"},
                         {"name": "Example Networks", "type": "3", "registrationDate": "2001-10-01"}],
               "companyForms": [{"descriptions": [{"languageCode": "3", "description": "Public limited company"}]}],
               "website": {"url": "www.example.fi"}, "companySituations": [], "registrationDate": "1896-12-19",
               "addresses": [{"type": 1, "postOffices": [{"city": "ESPOO", "languageCode": "1"}]}]}
    seen = []

    def handler(req):
        seen.append(dict(req.url.params))
        return httpx.Response(200, json={"totalResults": 1, "companies": [company]})

    out = collect(Prh(), "Example Oyj", org_ctx(make_ctx, handler, "Example Oyj"))
    assert seen == [{"name": "Example"}]
    org = next(f for f in findings(out, "organization") if f.value == "Example Oyj")
    assert org.data["register"] == "Business ID 1234567-8" and org.data["legal_form"] == "Public limited company"
    assert org.data["former_names"] == [{"name": "Oy Example Ab", "from": "1966-06-10", "to": "1997-08-31"}]
    assert org.data["trade_names"] == ["Example Networks"] and org.data["city"] == "Espoo"
    assert "domain:example.fi" in {r.dst for r in relations(out, "has_domain")}


# -- Czech Republic -----------------------------------------------------------------------------------

def test_czech_boards_with_dates_and_shareholders(make_ctx):
    from echoint.modules.registers_intl import Ares

    subject = {"ico": "12345678", "obchodniJmeno": "Example Auto a.s.", "datumVzniku": "1990-11-20", "dic": "CZ12345678",
               "sidlo": {"nazevObce": "Mladá Boleslav", "textovaAdresa": "tř. X 1, Mladá Boleslav"}}
    member = lambda first, last, start, end=None, role="člen představenstva": {  # noqa: E731
        "datumZapisu": start, **({"datumVymazu": end} if end else {}),
        "clenstvi": {"clenstvi": {"vznikClenstvi": start, **({"zanikClenstvi": end} if end else {})},
                     "funkce": {"nazev": role}},
        "fyzickaOsoba": {"jmeno": first, "prijmeni": last, "datumNarozeni": "1970-01-01",
                         "adresa": {"textovaAdresa": "Musterstraße 1, Musterstadt"}}}
    vr = {"zaznamy": [{"primarniZaznam": True, "stavSubjektu": "AKTIVNI",
                       "spisovaZnacka": [{"soud": "MSPH", "oddil": "B", "vlozka": 332}],
                       "obchodniJmeno": [{"hodnota": "Example Auto a.s.", "datumZapisu": "2023-03-31"},
                                         {"hodnota": "EXAMPLE, automobilová a.s.", "datumZapisu": "1991-04-02",
                                          "datumVymazu": "1998-02-06"}],
                       "statutarniOrgany": [{"nazevOrganu": "představenstvo", "clenoveOrganu": [
                           member("JAN", "NOVÁK", "2023-06-01"),
                           member("KARL-HEINZ", "BEISPIEL", "2016-08-01", "2021-09-30")]}],
                       "ostatniOrgany": [{"nazevOrganu": "Dozorčí rada", "clenoveOrganu": [
                           member("ANNA", "NOVÁKOVÁ", "2020-01-01", role="členka dozorčí rady")]}],
                       "akcionari": [{"clenoveOrganu": [{"datumZapisu": "2007-08-22", "nazevAngazma": "Akcionář",
                                                         "pravnickaOsoba": {"obchodniJmeno": "EXAMPLE FINANCE S.A."}}]}]}]}

    def handler(req):
        if req.method == "POST":
            assert json.loads(req.content)["obchodniJmeno"] == "Example Auto a.s."
            return httpx.Response(200, json={"ekonomickeSubjekty": [subject]})
        return httpx.Response(200, json=vr)

    out = collect(Ares(), "Example Auto a.s.", org_ctx(make_ctx, handler, "Example Auto a.s."))
    org = next(f for f in findings(out, "organization") if f.value == "Example Auto a.s.")
    assert org.data["register"] == "IČO 12345678" and org.data["file_number"] == "B 332 (MSPH)"
    assert org.data["former_names"][0]["name"] == "EXAMPLE, automobilová a.s."
    people = {f.value: (f.data["status"], f.data["role"], f.data["first_seen"]) for f in findings(out, "person")}
    assert people == {"Jan Novák": ("current", "člen představenstva", "2023-06"),
                      "Anna Nováková": ("current", "členka dozorčí rady", "2020-01"),
                      "Karl-Heinz Beispiel": ("former", "člen představenstva", "2016-08")}
    left = next(r for r in relations(out, "worked_at"))
    assert left.data["valid_from"] == "2016-08-01" and left.data["valid_to"] == "2021-09-30"
    assert "organization:EXAMPLE FINANCE S.A." in {r.src for r in relations(out, "shareholder_of")}
    no_private_data(out, "1970-01-01", "Musterstraße")


# -- Switzerland --------------------------------------------------------------------------------------

def test_sogc_notices_name_people_joining_and_leaving():
    from echoint.modules.registers_intl import sogc_people

    de = ("Example AG, in Zürich, CHE-123.456.789, Aktiengesellschaft (SHAB Nr. 1). Ausgeschiedene Personen und "
          "erloschene Unterschriften: Muster, Hans, deutscher Staatsangehöriger, in Zürich, Mitglied, mit "
          "Kollektivunterschrift zu zweien. Eingetragene Personen neu oder mutierend: Meier, Anna Lena, von Basel, "
          "in Bern, Präsidentin des Verwaltungsrates, mit Einzelunterschrift; Revisions AG (CHE-111.222.333), in "
          "Zürich, Revisionsstelle.")
    assert sogc_people(de) == [("Hans Muster", "Mitglied", "left", "person"),
                               ("Anna Meier", "Präsidentin des Verwaltungsrates", "joined", "person"),
                               ("Revisions AG", "Revisionsstelle", "joined", "organization")]
    fr = ("Personne(s) et signature(s) radiée(s): Dupont, Jean, de Genève, à Lausanne, membre, avec signature "
          "collective à deux.")
    assert sogc_people(fr) == [("Jean Dupont", "membre", "left", "person")]


def test_zefix_company_and_people_from_notices(make_ctx):
    from echoint.modules.registers_intl import Zefix

    full = [{"name": "Example AG", "uid": "CHE123456789", "legalSeat": "Zürich", "status": "ACTIVE",
             "legalForm": {"name": {"de": "Aktiengesellschaft", "en": "Corporation"}}, "purpose": "Software.",
             "capitalNominal": "100000", "capitalCurrency": "CHF", "address": {"city": "Zürich", "street": "X"},
             "oldNames": [{"name": "Old Example AG", "sequenceNr": 1}], "cantonalExcerptWeb": "https://zh.chregister.ch/x",
             "auditCompanies": [{"name": "Revisions AG", "uid": "CHE111222333"}],
             "sogcPub": [
                 {"sogcDate": "2021-05-03", "message": "Eingetragene Personen neu oder mutierend: Muster, Hans, "
                                                       "von Zürich, in Bern, Mitglied, mit Kollektivunterschrift zu zweien."},
                 {"sogcDate": "2024-02-01", "message": "Ausgeschiedene Personen und erloschene Unterschriften: Muster, "
                                                       "Hans, von Zürich, in Bern, Mitglied, mit Kollektivunterschrift zu zweien."}]}]
    auth = []

    def handler(req):
        auth.append(req.headers.get("authorization"))
        if req.method == "POST":
            return httpx.Response(200, json=[{"name": "Example AG", "uid": "CHE123456789"}])
        return httpx.Response(200, json=full)

    ctx = org_ctx(make_ctx, handler, "Example AG", country="ch")
    ctx.config.keys["zefix"] = "user:secret"
    out = collect(Zefix(), "Example AG", ctx)
    assert auth[0] == "Basic dXNlcjpzZWNyZXQ="
    org = next(f for f in findings(out, "organization") if f.value == "Example AG")
    assert org.data["register"] == "UID CHE-123.456.789" and org.data["capital"] == "100000 CHF"
    (hans,) = findings(out, "person")
    assert hans.value == "Hans Muster" and hans.data["status"] == "former" and hans.data["first_seen"] == "2021-05"
    assert any(r.src == "organization:Revisions AG" for r in relations(out, "officer_of"))


# -- OpenCorporates -----------------------------------------------------------------------------------

def test_opencorporates_company_and_dated_officers(make_ctx):
    from echoint.modules.registers_intl import OpenCorporatesCompany

    seen = []
    search = {"results": {"companies": [{"company": {
        "name": "EXAMPLE LIMITED", "company_number": "01234567", "jurisdiction_code": "gb", "current_status": "Active",
        "incorporation_date": "2001-02-03", "opencorporates_url": "https://opencorporates.com/companies/gb/01234567",
        "previous_names": [{"company_name": "OLD EXAMPLE LIMITED", "con_date": "2010-01-01"}]}}]}}
    detail = {"results": {"company": {"officers": [
        {"officer": {"name": "DOE, Jane", "position": "director", "start_date": "2015-01-01"}},
        {"officer": {"name": "John SMITH", "position": "secretary", "start_date": "2001-02-03", "end_date": "2012-12-31"}},
        {"officer": {"name": "EXAMPLE SECRETARIES LTD", "position": "corporate-secretary"}}]}}}

    def handler(req):
        seen.append((req.url.path, dict(req.url.params)))
        return httpx.Response(200, json=detail if req.url.path.endswith("/01234567") else search)

    ctx = org_ctx(make_ctx, handler, "Example Ltd", country="gb")   # "Ltd" alone could be UK or Ireland
    ctx.config.keys["opencorporates"] = "tok"
    out = collect(OpenCorporatesCompany(), "Example Ltd", ctx)
    assert seen[0][1]["jurisdiction_code"] == "gb" and seen[0][1]["api_token"] == "tok" and len(seen) == 2
    org = next(f for f in findings(out, "organization") if f.value == "Example Ltd")
    assert org.data["register"] == "GB 01234567" and org.data["former_names"][0]["name"] == "OLD EXAMPLE LIMITED"
    people = {f.value: f.data["status"] for f in findings(out, "person")}
    assert people == {"Jane Doe": "current", "John Smith": "former"}
    assert any(r.src == "organization:EXAMPLE SECRETARIES LTD" for r in relations(out, "officer_of"))
