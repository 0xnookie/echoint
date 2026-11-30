"""Presentation helpers shared by console, HTML, CSV and Markdown output."""

from __future__ import annotations

from typing import Any

from echoint.core.models import Finding, ScanReport

KIND_TITLES = {
    "issue": "Security issues",
    "stealer": "Infostealer infections",
    "breach": "Data breaches",
    "paste": "Pastes",
    "account": "Accounts",
    "profile": "Profiles",
    "person": "People",
    "organization": "Organisations",
    "location": "Locations",
    "email": "Email addresses",
    "subdomain": "Hosts & subdomains",
    "ip": "IP addresses",
    "network": "Networks / ASNs",
    "port": "Open ports",
    "vuln": "Vulnerabilities (CVE)",
    "hostname": "Related hostnames",
    "url": "Interesting URLs",
    "code": "Code references",
    "key": "Keys",
    "dns": "DNS records",
    "registration": "Registration (RDAP/WHOIS)",
    "tech": "Technologies & services",
    "social": "Social links",
    "archive": "Web archive history",
    "info": "Notes",
}


def _join(values: Any, limit: int = 6) -> str:
    if not values:
        return ""
    if not isinstance(values, (list, tuple, set)):
        return str(values)
    values = [str(v) for v in values if v not in (None, "")]
    extra = len(values) - limit
    return ", ".join(values[:limit]) + (f" (+{extra})" if extra > 0 else "")


def _num(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value or "")


def label(f: Finding) -> str:
    if f.kind == "breach":
        return str(f.data.get("title") or f.value)
    return f.value


def detail(f: Finding) -> str:
    """One-line human summary of a finding's data."""
    d = f.data
    k = f.kind
    parts: list[str] = []
    if k == "subdomain":
        if d.get("ips"):
            parts.append(_join(d["ips"], 4))
        if d.get("cname"):
            parts.append("CNAME " + _join(d["cname"], 2))
        if d.get("resolved") is False and not d.get("cname"):
            parts.append("does not resolve")
        if d.get("wildcard"):
            parts.append("wildcard")
        if d.get("role"):
            parts.append(d["role"])
    elif k == "ip":
        parts += [_join(d.get("hostnames"), 3), d.get("asn", ""),
                  ("ports " + _join(d.get("ports"), 8)) if d.get("ports") else "", _join(d.get("tags"))]
    elif k == "breach":
        parts += [str(d.get("breach_date") or ""), (_num(d["accounts"]) + " accounts") if d.get("accounts") else "",
                  _join(d.get("data_classes"), 6), d.get("scope", "")]
    elif k == "stealer":
        parts += [d.get("stealer_family", ""), d.get("operating_system", "") if d.get("operating_system") != "Not Found" else "",
                  (f"{d.get('corporate_services')} corporate / {d.get('user_services')} user logins"
                   if d.get("corporate_services") is not None else ""),
                  ("login pages: " + _join(d.get("top_employee_urls"), 3)) if d.get("top_employee_urls") else "",
                  ("websites: " + _join(d.get("websites"), 4)) if d.get("websites") else ""]
    elif k == "paste":
        parts += [d.get("title", ""), d.get("date", "")]
    elif k in ("account", "profile"):
        parts.append(str(d.get("site", "")))
        if d.get("title"):
            parts.append(f"“{d['title'][:90]}”")
        for key in ("name", "display_name", "description", "username", "location", "company", "created", "joined",
                    "first_archived", "last_archived", "followers", "karma", "public_repos", "works", "evidence"):
            if d.get(key) not in (None, ""):
                v = d[key]
                if key == "description":
                    v = str(v)[:90]
                parts.append(f"{key.replace('_', ' ')}: {v}"
                             if key not in ("name", "display_name", "evidence", "description") else str(v))
        if d.get("verified"):
            parts.append("verified")
        if d.get("institutions"):
            parts.append("institutions: " + _join(d["institutions"], 3))
    elif k == "person":
        parts += [d.get("context", ""), _join(d.get("emails")), d.get("position", ""), d.get("title", "")]
    elif k in ("organization", "location"):
        parts += [d.get("type", ""), d.get("role", ""), d.get("context", "")]
    elif k == "email":
        parts += [d.get("name", ""), d.get("position", ""), d.get("context", ""),
                  ("verified by " + _join(d.get("verified_by"))) if d.get("verified_by") else "",
                  ("breaches: " + _join(d.get("breaches"))) if d.get("breaches") else "",
                  "exposed in breaches" if d.get("exposed") else ""]
    elif k == "network":
        parts += [_join(d.get("prefixes") or d.get("cidr")), d.get("country", ""),
                  f"{len(d['ips'])} IP(s)" if d.get("ips") else d.get("ip", ""), d.get("city", ""),
                  d.get("abuse_email", "")]
    elif k == "port":
        parts += [d.get("product", ""), _join(d.get("hostnames"), 3), d.get("http_title", "")]
    elif k == "vuln":
        parts += [_join(d.get("ips"), 5)]
    elif k == "hostname":
        parts += [d.get("ip", ""), d.get("via", "")]
    elif k == "url":
        parts += [d.get("category", ""), d.get("first_seen", "") or d.get("seen", ""),
                  f"HTTP {d['status']}" if d.get("status") else "", d.get("title", ""),
                  f"role: {d['role']}" if d.get("role") else "", d.get("snippet", "")[:140], d.get("note", "")]
    elif k == "code":
        parts += [d.get("repo", ""), d.get("path", ""), "possible secret" if d.get("possible_secret") else "",
                  f"{d['commits']} commits" if d.get("commits") else ""]
    elif k == "key":
        parts += [_join(d.get("uids") or d.get("emails"), 3), d.get("created", "")]
    elif k == "registration":
        parts += [d.get("registrar", ""), f"created {d['created']}" if d.get("created") else "",
                  f"expires {d['expires']}" if d.get("expires") else "",
                  ("NS " + _join(d.get("nameservers"), 3)) if d.get("nameservers") else "",
                  ("DNSSEC on" if d.get("dnssec") else "DNSSEC off") if "dnssec" in d else ""]
    elif k == "tech":
        parts += [d.get("category", ""), d.get("evidence", "")]
    elif k == "social":
        parts += [d.get("site", "")]
    elif k == "archive":
        parts += [f"{d.get('first_capture')} -> {d.get('last_capture')}" if d.get("first_capture") else "",
                  f"{_num(d.get('unique_urls'))} unique URLs" if d.get("unique_urls") else "",
                  ", ".join(f"{v} {c}" for c, v in (d.get("interesting") or {}).items())]
    elif k == "issue":
        parts += [_join(d.get("hostnames"), 3), d.get("detail", ""),
                  ("missing: " + _join(d.get("missing"))) if d.get("missing") else "", d.get("cname", "")]
    elif k == "dns":
        pass
    else:
        for key, v in list(d.items())[:4]:
            if v not in (None, "", [], {}) and not isinstance(v, dict):
                parts.append(f"{key.replace('_', ' ')}: {_join(v, 4)}")
    if d.get("confidence") and k != "info":
        parts.insert(0, f"[{d['confidence']} confidence]")
    return " · ".join(p for p in parts if p)


REL_LABELS = {
    "has_account": "has account", "has_profile": "has profile", "has_email": "has email", "uses_email": "uses email",
    "has_username": "uses username", "works_at": "works at", "worked_at": "worked at", "educated_at": "studied at",
    "affiliated_with": "affiliated with", "located_in": "located in", "same_as": "same as", "exposed_in": "exposed in",
    "infected_by": "infected by", "has_subdomain": "has subdomain", "resolves_to": "resolves to",
    "announced_by": "announced by", "hosted_by": "hosted by", "associated_with": "associated with",
    "links_to": "links to", "has_key": "has key", "registered_as": "registered as", "pivot": "pivoted to",
    "mentioned_on": "mentioned on", "has_domain": "has domain", "officer_of": "officer of", "leads": "leads",
    "shareholder_of": "shareholder of", "taken_over_by": "taken over by",
    "password_leaked_in": "password leaked in", "credentials_stolen_by": "credentials stolen by",
    "redirects_to": "redirects to", "operates": "operates", "operated": "operated", "part_of": "part of",
    "preceded": "preceded", "named_in_filings_of": "named in filings of",
}


def node_label(node: str) -> str:
    kind, _, value = node.partition(":")
    return f"{value} ({kind})"


def relation_line(r: dict) -> str:
    return (f"{node_label(r['src'])} —{REL_LABELS.get(r['rel'], r['rel'])}→ {node_label(r['dst'])} "
            f"[{r['confidence']}]" + (f" · {'; '.join(r['evidence'])[:160]}" if r.get("evidence") else ""))


def key_relations(graph: dict, limit: int = 60) -> list[dict]:
    """Most informative edges first: explicit (non-derived) person/identity edges, by confidence."""
    order = {"confirmed": 0, "high": 1, "medium": 2, "low": 3}
    pri = {"leads": 0, "works_at": 0, "worked_at": 0, "officer_of": 0, "shareholder_of": 1, "educated_at": 1, "has_email": 1, "has_username": 1,
           "same_as": 1, "has_account": 2, "affiliated_with": 2, "mentioned_on": 2, "located_in": 3,
           "infected_by": 0, "credentials_stolen_by": 0, "password_leaked_in": 1, "exposed_in": 4,
           "operates": 1, "operated": 1, "part_of": 1, "preceded": 1, "redirects_to": 2}
    edges = [e for e in graph["edges"] if e["rel"] not in ("resolves_to", "announced_by", "has_subdomain")]
    # guessed addresses are leads, not relationships: they go last
    edges.sort(key=lambda e: (bool((e.get("data") or {}).get("guess")), e["sources"] == ["derived"],
                              pri.get(e["rel"], 5), order.get(e["confidence"], 9)))
    return edges[:limit]


def link_for(f: Finding) -> str | None:
    v = f.value
    if v.startswith(("http://", "https://")):
        return v
    for key in ("url", "osm_url", "archive", "scan", "browse"):
        if isinstance(f.data.get(key), str) and f.data[key].startswith("http"):
            return f.data[key]
    return None


def highlights(report: ScanReport, limit: int = 12) -> list[Finding]:
    ranked = [f for f in report.results.sorted() if f.severity in ("critical", "high", "medium")]
    order = {"critical": 0, "high": 1, "medium": 2}
    ranked.sort(key=lambda f: order[f.severity])
    return ranked[:limit]


def exposure_score(report: ScanReport) -> int:
    """Rough 0-100 footprint/exposure score (higher = more exposed)."""
    weights = {"critical": 25, "high": 8, "medium": 3, "low": 1, "info": 0}
    # in a person/email/username case, merged domain or IP scans are employer context, not the person's exposure
    context: set[str] = set()
    if report.target_type.value in ("person", "email", "username"):
        for scan in report.options.get("merged_from") or []:
            kind, _, value = str(scan).partition(":")
            if kind in ("domain", "ip"):
                context.add(value)
    own = [f for f in report.results if f.target not in context]
    raw = sum(weights[f.severity] for f in own)
    raw += min(20, sum(1 for f in own if f.kind in ("account", "profile")))  # visibility
    return min(100, raw)
