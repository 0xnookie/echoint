"""Entity/relationship graph built from findings plus the explicit relations modules emit."""

from __future__ import annotations

from typing import Any
from xml.sax.saxutils import escape as xml_escape

from echoint.core.exposure import credential_confidence, credential_data, link_people_to_emails, password_exposure
from echoint.core.models import Relation, ScanReport, is_guess, node_id, split_node

# finding kind -> relation from its owner (the scan target or a pivoted sub-target)
OWNER_RELATIONS = {
    "account": "has_account",
    "profile": "has_profile",
    "email": "uses_email",
    "breach": "exposed_in",
    "paste": "exposed_in",
    "stealer": "infected_by",
    "subdomain": "has_subdomain",
    "organization": "affiliated_with",
    "person": "associated_with",
    "location": "located_in",
    "key": "has_key",
    "social": "links_to",
    "network": "hosted_by",
    "registration": "registered_as",
}
GRAPH_KINDS = set(OWNER_RELATIONS) | {"ip", "domain", "username"}
DOMAIN_TARGET_SKIP = {"breach"}  # breaches of a website are about the site, still keep below


def _owner(report: ScanReport, target: str | None) -> str:
    if target is None:
        return node_id(report.target_type, report.target)
    if "@" in target:
        return node_id("email", target)
    if " " in target:
        return node_id("person", target)
    if "." in target and report.target_type.value == "domain":
        return node_id("domain", target)
    return node_id("username", target)


def derive_relations(report: ScanReport, max_edges: int = 5000) -> list[Relation]:
    """Turn findings into edges. Explicit module relations are kept as-is and take precedence."""
    derived: list[Relation] = []
    is_domain = report.target_type.value == "domain"
    pivot_targets: set[str] = set()
    for f in report.results:
        if f.kind not in GRAPH_KINDS:
            continue
        if f.kind == "email" and f.data.get("role_address"):
            continue  # an organisation's contact inbox (info@, hallo@) is not the person's address
        if f.kind == "email" and is_guess(f.data):
            continue  # a guessed address: only its own 'has_email ... unverified' edge, never 'uses email'
        if f.target:
            pivot_targets.add(f.target)
        owner = _owner(report, f.target)
        rel = OWNER_RELATIONS.get(f.kind)
        conf = f.data.get("confidence") if f.data.get("confidence") in ("low", "medium", "high", "confirmed") else "medium"
        data: dict = {}
        exposure = password_exposure(f)
        if exposure and not owner.startswith("domain:"):
            # an identity's password left a breached service, or an infostealer captured its logins
            rel = "credentials_stolen_by" if exposure == "stolen" else "password_leaked_in"
            data = credential_data(f)
            conf = credential_confidence(f)
        if rel:
            if is_domain and f.kind == "subdomain" and f.value == report.target:
                pass
            else:
                derived.append(Relation(owner, rel, node_id(f.kind, f.value), "derived", conf,
                                        evidence=[data.get("label") or f"{', '.join(f.sources)}"], data=data))
        if f.kind == "subdomain":
            for ip in f.data.get("ips", [])[:8]:
                derived.append(Relation(node_id("subdomain", f.value), "resolves_to", node_id("ip", ip), "derived", "high"))
        if f.kind == "ip" and f.data.get("asn"):
            derived.append(Relation(node_id("ip", f.value), "announced_by", node_id("network", f.data["asn"]),
                                    "derived", "high"))
        if len(derived) >= max_edges:
            break
    root = node_id(report.target_type, report.target)
    findings = list(report.results)
    roots = [report.target] if report.target_type.value == "person" else []
    explicit = {(r.src, r.dst) for r in report.results.relations}
    derived += [r for r in link_people_to_emails(findings, roots) if (r.src, r.dst) not in explicit]
    for t in pivot_targets:
        child = _owner(report, t)
        if child != root and not any(r.dst == child for r in report.results.relations):
            derived.append(Relation(root, "pivot", child, "derived", "low", evidence=["pivot target"]))
    return derived


def build_graph(report: ScanReport) -> dict[str, Any]:
    """Return {"nodes": [...], "edges": [...]} with every relation (explicit + derived)."""
    rels: dict[tuple[str, str, str], Relation] = {r.key: r for r in report.results.relations}
    for r in derive_relations(report):
        if r.key in rels:
            continue
        # don't duplicate an explicit edge between the same nodes with a more specific type
        if any(k[0] == r.src and k[2] == r.dst for k in rels):
            continue
        rels[r.key] = r
    findings = {}
    for f in report.results:
        findings.setdefault(node_id(f.kind, f.value), f)
    nodes: dict[str, dict[str, Any]] = {}
    root = node_id(report.target_type, report.target)
    for r in rels.values():
        for n in (r.src, r.dst):
            if n in nodes:
                continue
            kind, value = split_node(n)
            f = findings.get(n)
            label = value
            if f is not None and f.kind == "breach":
                label = str(f.data.get("title") or value)
            nodes[n] = {"id": n, "kind": kind, "label": label, "root": n == root,
                        "severity": f.severity if f is not None else "info"}
    if root not in nodes:
        kind, value = split_node(root)
        nodes[root] = {"id": root, "kind": kind, "label": value, "root": True, "severity": "info"}
    edges = [r.to_dict() for r in rels.values()]
    return {"nodes": list(nodes.values()), "edges": edges}


def to_graphml(report: ScanReport) -> str:
    g = build_graph(report)
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
           '<key id="label" for="node" attr.name="label" attr.type="string"/>',
           '<key id="kind" for="node" attr.name="kind" attr.type="string"/>',
           '<key id="severity" for="node" attr.name="severity" attr.type="string"/>',
           '<key id="rel" for="edge" attr.name="relation" attr.type="string"/>',
           '<key id="confidence" for="edge" attr.name="confidence" attr.type="string"/>',
           '<key id="evidence" for="edge" attr.name="evidence" attr.type="string"/>',
           f'<graph id="{xml_escape(report.target)}" edgedefault="directed">']
    ids = {n["id"]: f"n{i}" for i, n in enumerate(g["nodes"])}
    for n in g["nodes"]:
        out.append(f'<node id="{ids[n["id"]]}"><data key="label">{xml_escape(n["label"])}</data>'
                   f'<data key="kind">{xml_escape(n["kind"])}</data><data key="severity">{n["severity"]}</data></node>')
    for i, e in enumerate(g["edges"]):
        out.append(f'<edge id="e{i}" source="{ids[e["src"]]}" target="{ids[e["dst"]]}">'
                   f'<data key="rel">{xml_escape(e["rel"])}</data><data key="confidence">{e["confidence"]}</data>'
                   f'<data key="evidence">{xml_escape("; ".join(e["evidence"])[:500])}</data></edge>')
    out += ["</graph>", "</graphml>"]
    return "\n".join(out)
