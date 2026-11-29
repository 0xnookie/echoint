"""Case metadata & retention, scan diffs, report verification, confirmation rule, provenance, account checks."""

import json
from datetime import date, timedelta

import httpx
import pytest

from echoint.casemeta import init_case, load_meta, prune
from echoint.core.models import Finding, Relation, ScanReport, TargetType
from echoint.diff import diff_reports
from echoint.modules.base import PersonHints, ScanOptions
from echoint.verify import verify

from conftest import collect


def report(findings=(), relations=(), target="Jane Doe", ttype=TargetType.PERSON) -> ScanReport:
    r = ScanReport(target=target, target_type=ttype, tool_version="t")
    for f in findings:
        r.results.add(f)
    for rel in relations:
        r.results.add_relation(rel)
    return r


def test_case_meta_and_prune(tmp_path):
    init_case(tmp_path / "self", title="Me", purpose="Self-audit", subject="self", retention_days=30)
    old = tmp_path / "old"
    init_case(old, title="Old", purpose="Assessment", subject="organisation", retention_days=1)
    meta = load_meta(old)
    meta.retain_until = (date.today() - timedelta(days=1)).isoformat()
    (old / "meta.json").write_text(json.dumps(meta.to_dict()), encoding="utf-8")
    assert load_meta(tmp_path / "self").subject == "self"
    with pytest.raises(FileExistsError):
        init_case(tmp_path / "self", title="", purpose="x", subject="self")
    with pytest.raises(ValueError):
        init_case(tmp_path / "nopurpose", title="", purpose=" ", subject="self")
    assert prune(tmp_path) == [old.resolve()] and old.exists()          # dry run lists only
    prune(tmp_path, apply=True)
    assert not old.exists() and (tmp_path / "self").exists()


def test_diff_reports():
    a = report([Finding("account", "https://x.example/jane", "t", {"confidence": "medium"}),
                Finding("email", "jane@acme.example", "t")])
    b = report([Finding("account", "https://x.example/jane", "t", {"confidence": "high"}),
                Finding("breach", "Forum", "t", {}, severity="high")])
    d = diff_reports(a, b)
    assert [f.value for f in d["added"]] == ["Forum"] and [f.value for f in d["removed"]] == ["jane@acme.example"]
    assert d["changed"][0]["confidence"] == ("medium", "high")


def test_verify_report_flags_unsupported_claims():
    case = report([Finding("account", "https://www.linkedin.com/in/janedoe", "t", {"confidence": "high"}),
                   Finding("email", "jane@acme.example", "t")],
                  [Relation("person:Jane Doe", "works_at", "organization:ACME", "person-pages", "high")])
    text = "\n".join([
        "Works at ACME (high): https://linkedin.com/in/janedoe/",          # ok: same URL, other form
        "Instagram: https://www.instagram.com/jane.invented/",            # not in the case
        "Mail: jane@acme.example, also jd@other.example",                 # second address unsupported
        "Employment at ACME is confirmed.",                               # no confirmed edge
        "Leaked hash 5f4dcc3b5aa765d61d8327deb882cf99",                   # credential material
        "Call +49 221 1234567",                                           # phone number
    ])
    kinds = [(i.line, i.kind) for i in verify(text, case, allow_urls=["https://haveibeenpwned.com"])]
    assert kinds == [(2, "unsupported-url"), (3, "unsupported-email"), (4, "over-claim"), (5, "credential"),
                     (6, "minimise")]


def test_two_independent_modules_confirm_an_edge():
    rs = report().results
    rs.add_relation(Relation("person:Jane Doe", "works_at", "organization:ACME", "person-pages", "high"))
    rs.add_relation(Relation("person:Jane Doe", "works_at", "organization:ACME", "person-profiles", "high"))
    rs.add_relation(Relation("person:Jane Doe", "works_at", "organization:Other", "person-pages", "high"))
    rs.add_relation(Relation("person:Jane Doe", "works_at", "organization:Other", "person-pages", "high"))
    conf = {r.dst: r.confidence for r in rs.relations}
    assert conf == {"organization:ACME": "confirmed", "organization:Other": "high"}   # same module twice is not independent


def test_findings_carry_observation_times():
    f = Finding("email", "a@b.example", "t", observed_first="2026-01-01T00:00:00Z")
    f.merge(Finding("email", "a@b.example", "u", observed_first="2026-03-01T00:00:00Z"))
    assert (f.observed_first, f.observed_last) == ("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z")
    r = report([f])
    again = ScanReport.from_dict(json.loads(json.dumps(r.to_dict())))
    assert next(iter(again.results)).observed_first == "2026-01-01T00:00:00Z"


def test_maigret_check_types_and_control(make_ctx, monkeypatch):
    from echoint.modules import maigret

    db = {"engines": {}, "sites": {
        "StatusSite": {"url": "https://status.example/{username}", "urlMain": "https://status.example/", "checkType": "status_code",
                       "usernameClaimed": "a", "usernameUnclaimed": "nobodyx", "alexaRank": 1, "tags": ["coding"]},
        "LyingSite": {"url": "https://liar.example/{username}", "urlMain": "https://liar.example/", "checkType": "status_code",
                      "usernameClaimed": "a", "usernameUnclaimed": "nobodyx", "alexaRank": 2},
        "MsgSite": {"url": "https://msg.example/u/{username}", "urlMain": "https://msg.example/", "checkType": "message",
                    "absenceStrs": ["User not found"], "presenseStrs": ["profile-header"], "usernameClaimed": "a",
                    "usernameUnclaimed": "nobodyx", "alexaRank": 3},
        "AdultSite": {"url": "https://adult.example/{username}", "urlMain": "https://adult.example/", "tags": ["porn"],
                      "usernameClaimed": "a", "usernameUnclaimed": "b"}}}

    async def fake_db(ctx):
        return db

    monkeypatch.setattr(maigret, "load_db", fake_db)

    def handler(req):
        host, path = req.url.host, req.url.path
        if host == "status.example":
            return httpx.Response(200 if path == "/janedoe" else 404)
        if host == "liar.example":
            return httpx.Response(200)                     # says every name exists
        if host == "msg.example":
            return httpx.Response(200, text="<div class=profile-header>" if path.endswith("janedoe") else "User not found")
        return httpx.Response(200)

    mod = maigret.MaigretSites()
    out = collect(mod, "janedoe", make_ctx(handler, target_type=TargetType.USERNAME, main_target="janedoe"))
    assert sorted(f.data["site"] for f in out) == ["MsgSite", "StatusSite"]
    assert "1 unreliable site(s) dropped" in mod.notes[0]


def test_account_links_upgrades_only_with_strong_evidence(make_ctx):
    from echoint.modules.corroborate import AccountLinks

    pages = {"https://forum.example/jdoe": '<a href="https://www.linkedin.com/in/janedoe">my LinkedIn</a>',
             "https://other.example/jdoe": "<h1>Jane Doe</h1>"}
    ctx = make_ctx(lambda r: httpx.Response(200, text=pages.get(str(r.url), ""), headers={"content-type": "text/html"}),
                   options=ScanOptions(person=PersonHints()), target_type=TargetType.PERSON, main_target="Jane Doe")
    ctx.results.add(Finding("account", "https://www.linkedin.com/in/janedoe", "t", {"confidence": "high"}))
    linked = Finding("account", "https://forum.example/jdoe", "t", {"confidence": "medium"})
    named = Finding("account", "https://other.example/jdoe", "t", {"confidence": "medium"})
    ctx.results.add(linked)
    ctx.results.add(named)
    out = collect(AccountLinks(), "Jane Doe", ctx)
    assert linked.data["confidence"] == "high" and linked.data["link_status"] == "linked"
    assert named.data["confidence"] == "medium" and named.data["link_evidence"] == ["shows the name Jane Doe"]
    assert [r.dst for r in out if isinstance(r, Relation)] == ["account:https://forum.example/jdoe"]


def test_console_server_meta_and_changes(tmp_path):
    from echoint.console_server import CaseStore
    from echoint.report.exporters import to_json

    case = tmp_path / "jane"
    init_case(case, title="Jane", purpose="Self-audit", subject="self", retention_days=30)
    first = report([Finding("account", "https://x.example/jane", "t", {"confidence": "high"})])
    second = report([Finding("account", "https://x.example/jane", "t", {"confidence": "high"}),
                     Finding("breach", "Forum", "t", {}, severity="high")])
    second.started = first.started + 86400
    (case / "01-person.json").write_text(to_json(first), encoding="utf-8")
    (case / "02-person.json").write_text(to_json(second), encoding="utf-8")
    store = CaseStore(tmp_path)
    entry = store.manifest()["cases"][0]
    assert entry["subject"] == "self" and entry["changes"] == 1 and entry["scans"] == 2
    view = store.view("jane")
    assert view["meta"]["purpose"] == "Self-audit" and [r["v"] for r in view["changes"]["added"]] == ["Forum"]


@pytest.mark.parametrize("provider,key,payload", [
    ("Serper", "serper", {"organic": [{"title": "Jane Doe - ACME | LinkedIn", "link": "https://www.linkedin.com/in/jd", "snippet": "x"}]}),
    ("Exa", "exa", {"results": [{"title": "Jane Doe - ACME | LinkedIn", "url": "https://www.linkedin.com/in/jd", "text": "x"}]}),
    ("Tavily", "tavily", {"results": [{"title": "Jane Doe - ACME | LinkedIn", "url": "https://www.linkedin.com/in/jd", "content": "x"}]}),
])
def test_new_search_providers(make_ctx, provider, key, payload):
    import asyncio

    from echoint.core import search

    seen = {}

    def handler(req):
        seen["body"] = json.loads(req.content or b"{}")
        return httpx.Response(200, json=payload)

    ctx = make_ctx(handler, keys={key: "k"})
    results = asyncio.run(getattr(search, provider)().search(ctx, 'site:linkedin.com/in "ACME"', 10))
    assert results[0].url == "https://www.linkedin.com/in/jd"
    if provider in ("Exa", "Tavily"):   # site: becomes a domain filter
        assert "linkedin.com" in json.dumps(seen["body"]) and "site:" not in json.dumps(seen["body"])


def test_hunter_email_finder_skipped_when_passive(make_ctx):
    from echoint.modules.person import PersonEmails

    hosts = []

    def handler(req):
        hosts.append(req.url.host)
        return httpx.Response(404)

    ctx = make_ctx(handler, keys={"hunter": "k"}, target_type=TargetType.PERSON,
                   options=ScanOptions(passive=True, person=PersonHints(domain="acme.example")))
    mod = PersonEmails()
    collect(mod, "Jane Doe", ctx)
    assert "api.hunter.io" not in hosts and any("hunter email-finder skipped" in n for n in mod.notes)


def test_openalex_key_is_sent(make_ctx):
    from echoint.modules.person import PersonAcademic

    seen = []

    def handler(req):
        if req.url.host == "api.openalex.org":
            seen.append(dict(req.url.params))
            return httpx.Response(200, json={"results": []})
        return httpx.Response(404)

    collect(PersonAcademic(), "Jane Doe", make_ctx(handler, keys={"openalex": "secret"}, target_type=TargetType.PERSON))
    assert seen and seen[0].get("api_key") == "secret"
