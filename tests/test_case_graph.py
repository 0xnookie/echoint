import json

from echoint.case import format_relations, merge_reports, next_pivots, query_report, summarize
from echoint.cli import main
from echoint.core.graph import build_graph, to_graphml
from echoint.core.models import Finding, Relation, ScanReport, TargetType
from echoint.report.exporters import to_json


def person_report() -> ScanReport:
    r = ScanReport(target="Jane Doe", target_type=TargetType.PERSON, tool_version="t",
                   options={"purpose": "self-audit"})
    r.results.add(Finding("account", "https://github.com/janedoe", "person-github",
                          {"site": "GitHub", "username": "janedoe", "confidence": "high"}))
    r.results.add(Finding("organization", "ACME", "person-github"))
    r.results.add_relation(Relation("person:Jane Doe", "works_at", "organization:ACME", "person-github", "high",
                                    evidence="GitHub profile"))
    r.results.add(Finding("email", "jane@acme.com", "github-user (pivot)", {"context": "git commit"},
                          target="janedoe"))
    r.results.add(Finding("breach", "Adobe", "xposedornot (pivot)", {"title": "Adobe"}, severity="high",
                          target="jane@acme.com"))
    r.finished = r.started + 5
    return r


def test_relation_merge_raises_confidence_on_corroboration():
    from echoint.core.models import ResultSet

    rs = ResultSet()
    rs.add_relation(Relation("person:a", "works_at", "organization:x", "m1", "low", evidence="one"))
    rs.add_relation(Relation("person:a", "works_at", "organization:x", "m2", "low", evidence="two"))
    (rel,) = rs.relations
    assert rel.confidence == "medium" and rel.evidence == ["one", "two"] and rel.sources == ["m1", "m2"]


def test_graph_derives_ownership_edges():
    g = build_graph(person_report())
    edges = {(e["src"], e["rel"], e["dst"]) for e in g["edges"]}
    assert ("person:Jane Doe", "works_at", "organization:ACME") in edges
    assert ("person:Jane Doe", "has_account", "account:https://github.com/janedoe") in edges
    assert ("username:janedoe", "uses_email", "email:jane@acme.com") in edges
    assert ("email:jane@acme.com", "exposed_in", "breach:Adobe") in edges
    # no duplicate generic edge next to the explicit works_at
    assert ("person:Jane Doe", "affiliated_with", "organization:ACME") not in edges
    assert any(n["root"] and n["id"] == "person:Jane Doe" for n in g["nodes"])
    assert "<graphml" in to_graphml(person_report())


def test_json_roundtrip_and_queries(tmp_path):
    report = person_report()
    path = tmp_path / "r.json"
    path.write_text(to_json(report), encoding="utf-8")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["summary"]["relations"] >= 4 and data["graph"]["nodes"]
    back = ScanReport.from_dict(data)
    assert len(back.results) == len(report.results) and len(back.results.relations) == 1
    assert [f.value for f in query_report(back, kinds=["account"], min_confidence="high")] == ["https://github.com/janedoe"]
    assert [f.value for f in query_report(back, target="jane@acme.com")] == ["Adobe"]
    assert "works at" in format_relations(back) and "highlights:" in summarize(back)


def test_merge_attributes_secondary_scans():
    main_r = person_report()
    email_r = ScanReport(target="jane@acme.com", target_type=TargetType.EMAIL, tool_version="t")
    email_r.results.add(Finding("breach", "LinkedIn", "hibp", severity="high"))
    case = merge_reports([main_r, email_r], title="Jane Doe")
    breach = case.results.get("breach", "LinkedIn", target="jane@acme.com")
    assert breach is not None
    edges = {(r.src, r.rel, r.dst) for r in case.results.relations}
    assert ("email:jane@acme.com", "exposed_in", "breach:LinkedIn") in edges


def test_next_pivots_prefers_strong_identifiers():
    r = ScanReport(target="Jane Doe", target_type=TargetType.PERSON)
    r.results.add(Finding("account", "https://github.com/janedoe", "x", {"site": "GitHub", "username": "janedoe",
                                                                         "confidence": "high"}))
    r.results.add(Finding("account", "https://x.com/maybe", "x", {"site": "Twitter / X", "username": "maybe",
                                                                  "confidence": "low"}))
    r.results.add(Finding("email", "jd@acme.com", "x", {"confidence": "medium", "verified_by": ["Gravatar"]}))
    r.results.add(Finding("email", "123+x@users.noreply.github.com", "x", {"context": "git commit"}))
    pivots = {(t.value, v) for t, v, _ in next_pivots(r, set())}
    assert pivots == {("username", "janedoe"), ("email", "jd@acme.com")}


def test_cli_show_merge_and_skill(tmp_path, capsys):
    a = tmp_path / "a.json"
    a.write_text(to_json(person_report()), encoding="utf-8")
    assert main(["show", str(a), "--summary"]) == 0
    assert "target: Jane Doe" in capsys.readouterr().out
    assert main(["show", str(a), "--relations", "--explicit"]) == 0
    assert "works at" in capsys.readouterr().out
    out = tmp_path / "case.html"
    assert main(["merge", str(tmp_path / "*.json"), "-o", str(out), "-o", str(tmp_path / "case.md")]) == 0
    html = out.read_text(encoding="utf-8")
    assert 'id="echoint-data"' in html and "self-audit" in html and '"relations":[' in html
    assert main(["install-skill", "--dir", str(tmp_path / "skills")]) == 0
    skill = (tmp_path / "skills" / "echoint" / "SKILL.md").read_text(encoding="utf-8")
    assert skill.startswith("---\nname: echoint") and "Ground rules" in skill
    assert main(["install-skill", "--dir", str(tmp_path / "skills")]) == 1  # exists, no --force
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["show", str(bad)]) == 2
