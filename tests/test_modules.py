import json

import httpx

from conftest import FakeResolver, by_kind, collect
from echoint.core.models import TargetType
from echoint.modules.archives import Wayback, WaybackProfiles
from echoint.modules.breaches import HibpEmail, HudsonRock, LeakCheck, XposedOrNotEmail
from echoint.modules.dnsintel import DnsRecords, analyze_dmarc, analyze_spf, parse_rdap
from echoint.modules.enrich import IpEnrich, Resolve, takeover_service
from echoint.modules.harvest import PgpKeyserver, parse_keyserver_index, split_uid
from echoint.modules.sites import Site
from echoint.modules.subdomains import CrtSh, HackerTarget
from echoint.modules.username import FOUND, MISSING, UNKNOWN, check_site
from echoint.core.models import Finding


def json_response(data, status=200):
    return httpx.Response(status, content=json.dumps(data).encode(), headers={"content-type": "application/json"})


def test_crtsh_parses_names_and_emails(make_ctx):
    payload = [
        {"name_value": "*.example.com\nwww.example.com", "common_name": "example.com"},
        {"name_value": "api.example.com\nadmin@example.com", "common_name": "api.example.com"},
        {"name_value": "other.org", "common_name": "other.org"},
    ]
    ctx = make_ctx(lambda req: json_response(payload))
    found = collect(CrtSh(), "example.com", ctx)
    assert {f.value for f in by_kind(found, "subdomain")} == {"example.com", "www.example.com", "api.example.com"}
    assert [f.value for f in by_kind(found, "email")] == ["admin@example.com"]


def test_hackertarget_quota_error(make_ctx):
    import pytest
    from echoint.core.http import SourceError

    ctx = make_ctx(lambda req: httpx.Response(200, text="API count exceeded - Increase Quota with Membership"))
    with pytest.raises(SourceError):
        collect(HackerTarget(), "example.com", ctx)
    ctx = make_ctx(lambda req: httpx.Response(200, text="a.example.com,1.2.3.4\nb.example.com,5.6.7.8"))
    found = collect(HackerTarget(), "example.com", ctx)
    assert [(f.value, f.data["ips"]) for f in found] == [("a.example.com", ["1.2.3.4"]), ("b.example.com", ["5.6.7.8"])]


def test_wayback_listing_classification_and_fallback(make_ctx):
    calls = []

    def handler(req: httpx.Request):
        p = dict(req.url.params)
        calls.append(p)
        if p.get("collapse") == "timestamp:4":
            return json_response([["timestamp", "statuscode"], ["20050101000000", "200"], ["20210101000000", "200"]])
        if p.get("limit") == "-1":
            return json_response([["timestamp"], ["20261101000000"]])
        if p["url"].startswith("*."):
            return httpx.Response(504, text="gateway timeout")
        return json_response([
            ["original", "timestamp", "statuscode", "mimetype"],
            ["https://dev.example.com/.env", "20190101000000", "200", "text/plain"],
            ["https://example.com/login?password=secret123", "20200101000000", "200", "text/html"],
            ["https://example.com/about", "20200101000000", "200", "text/html"],
        ])

    ctx = make_ctx(handler)
    mod = Wayback()
    found = collect(mod, "example.com", ctx)
    urls = {f.value: f for f in by_kind(found, "url")}
    assert urls["https://dev.example.com/.env"].data["category"] == "sensitive-file"
    assert urls["https://example.com/login?password=secret123"].severity == "high"
    assert "https://example.com/about" not in urls
    assert "dev.example.com" in {f.value for f in by_kind(found, "subdomain")}
    archive = by_kind(found, "archive")[0]
    assert archive.data["first_capture"] == "2005-01-01" and archive.data["last_capture"] == "2026-11-01"
    assert any("fell back" in n for n in mod.notes)


def test_wayback_profiles(make_ctx):
    def handler(req):
        url = req.url.params["url"]
        if url == "twitter.com/someone":
            return json_response([["timestamp", "original"], ["20150301000000", "x"], ["20190701000000", "x"]])
        return json_response([])

    found = collect(WaybackProfiles(), "someone", make_ctx(handler))
    assert len(found) == 1
    assert found[0].value == "https://twitter.com/someone"
    assert found[0].data["first_archived"] == "2015-03" and found[0].data["last_archived"] == "2019-07"


def test_xposedornot_email(make_ctx):
    payload = {
        "ExposedBreaches": {"breaches_details": [
            {"breach": "Adobe", "domain": "adobe.com", "xposed_date": "2013", "xposed_records": "152445165",
             "xposed_data": "Email addresses;Passwords;Usernames", "password_risk": "easytocrack", "verified": "Yes"},
        ]},
        "BreachMetrics": {"risk": [{"risk_label": "Low", "risk_score": "10"}]},
        "PastesSummary": {"cnt": "0"},
    }
    found = collect(XposedOrNotEmail(), "a@example.com", make_ctx(lambda r: json_response(payload)))
    breach = by_kind(found, "breach")[0]
    assert breach.value == "Adobe" and breach.severity == "high"
    assert breach.data["accounts"] == 152445165
    assert "Passwords" in breach.data["data_classes"]
    missing = {"ExposedBreaches": None, "BreachMetrics": None, "PastesSummary": {"cnt": "0"}}
    assert collect(XposedOrNotEmail(), "a@example.com", make_ctx(lambda r: json_response(missing))) == []


def test_hibp_sends_key_and_handles_not_found(make_ctx):
    seen_headers = []

    def handler(req):
        seen_headers.append(req.headers.get("hibp-api-key"))
        path = req.url.path
        if path.endswith("/subscription/status"):
            return json_response({"Rpm": 6000, "IncludesStealerLogs": False})
        if "/breachedaccount/" in path:
            return json_response([{"Name": "Dropbox", "Title": "Dropbox", "BreachDate": "2012-07-01",
                                   "PwnCount": 68648009, "DataClasses": ["Email addresses", "Passwords"],
                                   "Description": "<a href='x'>Dropbox</a> breach"}])
        return httpx.Response(404)

    ctx = make_ctx(handler, keys={"hibp": "k123"}, target_type=TargetType.EMAIL)
    found = collect(HibpEmail(), "a@example.com", ctx)
    assert set(seen_headers) == {"k123"}
    (breach,) = found
    assert breach.value == "Dropbox" and breach.severity == "high"
    assert breach.data["description"] == "Dropbox breach"


def test_leakcheck(make_ctx):
    payload = {"success": True, "found": 2, "fields": ["username", "password"],
               "sources": [{"name": "Site.com", "date": "2019-01"}, {"name": "Other", "date": ""}]}
    found = collect(LeakCheck(), "a@example.com", make_ctx(lambda r: json_response(payload)))
    assert [f.value for f in by_kind(found, "breach")] == ["Site.com", "Other"]
    assert all(f.severity == "high" for f in by_kind(found, "breach"))
    assert collect(LeakCheck(), "x", make_ctx(lambda r: json_response({"success": False, "error": "Not found"}))) == []


def test_hudsonrock_dispatch(make_ctx):
    paths = []

    def handler(req):
        paths.append(req.url.path)
        return json_response({"stealers": [{"date_compromised": "2024-01-02T00:00:00.000Z",
                                            "total_corporate_services": 1, "total_user_services": 2}]})

    ctx = make_ctx(handler, target_type=TargetType.USERNAME, main_target="someone.name")
    found = collect(HudsonRock(), "someone.name", ctx)
    assert paths[-1].endswith("search-by-username")
    assert found[0].severity == "critical" and found[0].value == "Infostealer infection 2024-01-02"
    collect(HudsonRock(), "a@b.com", ctx)
    assert paths[-1].endswith("search-by-email")


def test_spf_dmarc_analysis():
    issues, includes = analyze_spf(["v=spf1 include:_spf.google.com include:sendgrid.net ~all"])
    assert issues == [] and includes == ["_spf.google.com", "sendgrid.net"]
    assert analyze_spf(["v=spf1 +all"])[0][0][1] == "high"
    assert analyze_spf([])[0][0][0] == "No SPF record"
    assert analyze_dmarc([])[0][1] == "medium"
    assert analyze_dmarc(["v=DMARC1; p=none; rua=mailto:x@example.com"])[0][1] == "low"
    assert analyze_dmarc(["v=DMARC1; p=reject"]) == []


def test_dns_module_fingerprints_services(make_ctx):
    answers = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "MX"): ["1 aspmx.l.google.com"],
        ("example.com", "NS"): ["ns1.cloudflare.com"],
        ("example.com", "TXT"): ["v=spf1 include:_spf.google.com -all", "atlassian-domain-verification=abc"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        ("selector1._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=" + "A" * 200],
    }
    found = collect(DnsRecords(), "example.com", make_ctx(dns=FakeResolver(answers)))
    tech = {f.value for f in by_kind(found, "tech")}
    assert {"Google Workspace", "Cloudflare DNS", "Atlassian"} <= tech
    issues = {f.value for f in by_kind(found, "issue")}
    assert "No DMARC record" not in issues and "No SPF record" not in issues
    assert "DKIM selector selector1" in {f.value for f in by_kind(found, "dns")}


def test_rdap_parsing():
    doc = {
        "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"}],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
        "secureDNS": {"delegationSigned": True},
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED-IANA"]]],
                      "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@iana.org"]]]}]}],
    }
    info = parse_rdap(doc)
    assert info["registrar"] == "RESERVED-IANA" and info["created"] == "1995-08-14"
    assert info["nameservers"] == ["a.iana-servers.net"] and info["dnssec"] is True
    assert info["abuse_email"] == "abuse@iana.org"


def test_pgp_keyserver_parsing(make_ctx):
    text = ("info:1:2\npub:ABCDEF0123456789:1:2048:1600000000::\n"
            "uid:Jane%20Doe%20(work)%20%3Cjane%40example.com%3E:1600000000::\n"
            "pub:FEDCBA9876543210:1:4096:1500000000::\nuid:noname%20%3Cx%40example.com%3E:1500000000::\n")
    keys = parse_keyserver_index(text)
    assert keys[0]["uids"] == ["Jane Doe (work) <jane@example.com>"]
    assert split_uid(keys[0]["uids"][0]) == ("Jane Doe", "jane@example.com")
    found = collect(PgpKeyserver(), "example.com", make_ctx(lambda r: httpx.Response(200, text=text)))
    assert {f.value for f in by_kind(found, "email")} == {"jane@example.com", "x@example.com"}
    assert [f.value for f in by_kind(found, "person")] == ["Jane Doe"]


def test_check_site_states(make_ctx):
    def handler(req):
        u = req.url.path.rsplit("/", 1)[-1]
        if u == "exists":
            return json_response({"name": "Exists Person"})
        if u == "boom":
            return httpx.Response(503)
        return httpx.Response(404)

    from echoint.modules.sites import pick

    site = Site("Demo", "https://demo.test/{u}", extract=pick(name="name"))
    ctx = make_ctx(handler)
    import asyncio

    assert asyncio.run(check_site(site, "exists", ctx))[:2] == (FOUND, {"name": "Exists Person"})
    assert asyncio.run(check_site(site, "nobody", ctx))[0] == MISSING
    assert asyncio.run(check_site(site, "boom", ctx))[0] == UNKNOWN
    strict = Site("Strict", "https://demo.test/{u}", pattern=r"^[a-z]{3,5}$")
    assert asyncio.run(check_site(strict, "toolongname", ctx))[0] == MISSING
    marker = Site("Marker", "https://demo.test/{u}", "absent", marker="Not Found Page")
    ctx2 = make_ctx(lambda r: httpx.Response(200, text="<title>Not Found Page</title>"))
    assert asyncio.run(check_site(marker, "x", ctx2))[0] == MISSING


def test_resolve_flags_takeover_and_wildcard(make_ctx):
    answers = {
        ("example.com", "A"): ["1.1.1.1"],
        ("www.example.com", "A"): ["1.1.1.1"],
        ("old.example.com", "CNAME"): ["ghost-app.herokuapp.com"],
        ("wild.example.com", "A"): ["9.9.9.9"],
        ("*.example.com", "A"): ["9.9.9.9"],
    }
    dns = FakeResolver(answers, nxdomain={"ghost-app.herokuapp.com"})
    ctx = make_ctx(dns=dns)
    for host in ("www.example.com", "old.example.com", "wild.example.com"):
        ctx.results.add(Finding("subdomain", host, "test"))
    found = collect(Resolve(), "example.com", ctx)
    issues = by_kind(found, "issue")
    assert issues and issues[0].severity == "high" and issues[0].data["service"] == "Heroku"
    wild = [f for f in by_kind(found, "subdomain") if f.value == "wild.example.com"][0]
    assert wild.data.get("wildcard") is True
    assert takeover_service("foo.s3.amazonaws.com") == "AWS S3"
    assert takeover_service("cdn.example.net") is None


def test_ip_enrich_skips_cdn_ports(make_ctx):
    def handler(req):
        ip = req.url.path.strip("/")
        tags = ["cdn"] if ip == "1.1.1.1" else []
        return json_response({"ports": [80, 443], "tags": tags, "vulns": ["CVE-2021-0001"] if not tags else [],
                              "hostnames": [], "cpes": []})

    dns = FakeResolver({("asn", "1.1.1.1"): {"asn": "13335", "prefix": "1.1.1.0/24", "country": "AU", "registry": "apnic"}})
    ctx = make_ctx(handler, dns=dns)
    ctx.results.add(Finding("ip", "1.1.1.1", "t", {"hostnames": ["a.example.com"]}))
    ctx.results.add(Finding("ip", "5.5.5.5", "t", {"hostnames": ["b.example.com"]}))
    found = collect(IpEnrich(), "example.com", ctx)
    ports = {f.value for f in by_kind(found, "port")}
    assert ports == {"5.5.5.5:80", "5.5.5.5:443"}
    assert [f.value for f in by_kind(found, "vuln")] == ["CVE-2021-0001"]
    assert [f.value for f in by_kind(found, "network")] == ["AS13335 TEST-AS"]
