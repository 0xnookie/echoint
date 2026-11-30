"""Self-contained HTML case console (Redstrike-style).

The page is a static single-page app: Python embeds a sanitised view model as JSON, the browser
renders it with ``textContent`` only (no HTML injection), links are restricted to http(s) and images
to embedded raster data URIs or https URLs.
"""

from __future__ import annotations

import html
import json
import re
import time
from importlib.resources import files
from typing import Any

from echoint.core.graph import build_graph
from echoint.core.models import CONFIDENCE_RANK, Finding, ScanReport, is_guess, node_id, split_node
from echoint.report.common import KIND_TITLES, REL_LABELS, detail, exposure_score, highlights, key_relations, label, link_for

KIND_COLORS = {"person": "#8f86ff", "email": "#e3b341", "account": "#3fb950", "profile": "#3fb950",
               "username": "#56d4dd", "organization": "#ff8a4c", "location": "#d2a8ff", "breach": "#ff6b5e",
               "stealer": "#ff3b30", "paste": "#ff6b5e", "domain": "#6cb6ff", "subdomain": "#6cb6ff",
               "ip": "#9aa3b2", "network": "#9aa3b2", "key": "#c9d1d9", "url": "#a5d6ff", "issue": "#f97316",
               "vuln": "#ef4444", "tech": "#a78bfa", "port": "#94a3b8"}
DEFAULT_COLOR = "#9aa3b2"
_DATA_IMG = re.compile(r"^data:image/(?:png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$")
MAX_GRAPH_EDGES = 260
_CONF_PREFIX = re.compile(r"^\[\w+ confidence\](?: · )?")  # the console has a confidence column


def e(value: object) -> str:  # kept for callers/tests that escape text
    return html.escape(str(value if value is not None else ""), quote=True)


def safe_url(u: Any) -> str:
    return u if isinstance(u, str) and re.match(r"^https?://", u, re.I) else ""


def safe_img(f: Finding) -> str:
    data = f.data.get("avatar_data")
    if isinstance(data, str) and _DATA_IMG.match(data):
        return data
    raw = f.data.get("avatar")
    if isinstance(raw, str) and raw.startswith("//"):
        raw = "https:" + raw
    return raw if isinstance(raw, str) and raw.startswith("https://") else ""


def _conf(f: Finding) -> str:
    c = f.data.get("confidence")
    return c if c in CONFIDENCE_RANK else ""


def identity(report: ScanReport, graph: dict) -> dict[str, Any]:
    """Pictures, organisations/roles, emails and locations tied to the root entity."""
    root = node_id(report.target_type, report.target)
    avatars, seen = [], set()
    # portraits first (team page, Gravatar, LinkedIn, Wikidata); code-hosting avatars are often logos/identicons
    site_pref = {"url": 0, "Gravatar": 1, "LinkedIn": 1, "Wikidata": 1, "XING": 1, "Keybase": 2, "GitHub": 4}
    ranked = sorted(report.results, key=lambda f: (-(CONFIDENCE_RANK.get(_conf(f) or "medium", 1)),
                                                    site_pref.get("url" if f.kind == "url" else str(f.data.get("site")), 3),
                                                    bool(f.target)))
    for f in ranked:
        img = safe_img(f)
        if not img or img in seen or (f.kind == "person" and f.data.get("status")):
            continue  # staff portraits (employees roster) never stand for the case target
        seen.add(img)
        site = f.data.get("site") or ("team page" if f.kind == "url" else f.kind)
        avatars.append({"img": img, "site": str(site), "conf": _conf(f) or "medium",
                        "label": label(f)[:120]})
    # low-confidence pictures (possible namesakes) go last; the page never shows one as "the" face
    avatars = [a for a in avatars if a["conf"] != "low"] + [a for a in avatars if a["conf"] == "low"]
    orgs, emails, locs = [], [], []
    guessed = {f.value for f in report.results if f.kind == "email" and is_guess(f.data)}
    seen_emails: set[str] = set()
    employers ={e2["dst"] for e2 in graph["edges"] if e2["src"] == root and e2["rel"] in ("works_at", "officer_of")}
    employer_domains = {e2["dst"] for e2 in graph["edges"] if e2["src"] in employers and e2["rel"] == "has_domain"}
    for edge in graph["edges"]:
        if edge["src"] != root:
            continue
        kind, value = split_node(edge["dst"])
        if edge["rel"] == "affiliated_with" and edge["dst"] in employer_domains:
            continue  # already shown as the employer itself
        if edge["rel"] in ("works_at", "worked_at", "officer_of", "educated_at", "affiliated_with") and kind in (
                "organization", "domain"):
            orgs.append({"name": value, "rel": REL_LABELS.get(edge["rel"], edge["rel"]),
                         "role": str(edge["data"].get("role") or edge["data"].get("position") or ""),
                         "conf": edge["confidence"], "ev": "; ".join(edge["evidence"])[:160],
                         "rt": str(edge["data"].get("role_type") or ""), "w": window(edge["data"])})
        elif kind == "email":
            if value not in seen_emails:
                seen_emails.add(value)
                emails.append({"v": value, "c": edge["confidence"], "p": value in guessed})
        elif kind == "location":
            locs.append(value)
    # addresses ECHOINT only guessed from the name come after the ones it found
    emails.sort(key=lambda e: (e["p"], -CONFIDENCE_RANK.get(e["c"], 0)))
    order = {"works at": 0, "officer of": 0, "worked at": 1, "studied at": 2, "affiliated with": 3}
    orgs.sort(key=lambda o: (order.get(o["rel"], 9), -CONFIDENCE_RANK.get(o["conf"], 0)))
    accounts = sum(1 for f in report.results if f.kind in ("account", "profile"))
    # OpenStreetMap links for the locations (geolocate module)
    maps = {f.value: f.data["osm_url"] for f in report.results
            if f.kind == "location" and str(f.data.get("osm_url", "")).startswith("https://www.openstreetmap.org/")}
    locs = list(dict.fromkeys(locs))[:5]
    return {"avatars": avatars[:12], "orgs": orgs[:20], "emails": emails[:20], "locations": locs,
            "maps": {loc: maps[loc] for loc in locs if loc in maps}, "accounts": accounts}


_CRED_RELS = ("password_leaked_in", "credentials_stolen_by")


def window(d: dict) -> str:
    """'2019-07 - 2025-07', 'since 2026-01', 'as of 2026-11' from an edge's dates."""
    a, b = str(d.get("valid_from") or "")[:10], str(d.get("valid_to") or "")[:10]
    if a and b:
        return f"{a} - {b}"
    if a:
        return f"since {a}"
    if b:
        return f"until {b}"
    as_of = str(d.get("as_of") or "").strip()
    if as_of in ("", "since"):
        return ""
    return as_of if as_of.startswith("since") else f"as of {as_of}"


def credentials(report: ScanReport, graph: dict) -> list[dict[str, Any]]:
    """Every identity whose password leaked or whose logins were stolen, with the person behind it."""
    labels = {n["id"]: n["label"] for n in graph["nodes"]}
    owners: dict[str, list[str]] = {}
    for e2 in graph["edges"]:
        if e2["rel"] in ("uses_email", "has_email") and e2["src"].startswith("person:"):
            owners.setdefault(e2["dst"], []).append(split_node(e2["src"])[1])
    rank = {"stolen": 6, "plaintext": 5, "weak hash": 4, "password": 3, "token": 3, "strong hash": 2, "hint": 1}
    out = []
    for e2 in graph["edges"]:
        if e2["rel"] not in _CRED_RELS:
            continue
        d = e2.get("data") or {}
        source = labels.get(e2["dst"], split_node(e2["dst"])[1])
        if e2["rel"] == "credentials_stolen_by":
            source = "Infostealer" + (f" ({d['stealer_family']})" if d.get("stealer_family") else "")
        out.append({"id": split_node(e2["src"])[1], "kind": split_node(e2["src"])[0], "breach": source[:120],
                    "exp": str(d.get("exposure") or ""), "label": str(d.get("label") or ""),
                    "date": str(d.get("breach_date") or d.get("date_compromised") or ""),
                    "sites": d.get("captured_sites") or d.get("corporate_logins") or 0,
                    "people": owners.get(e2["src"], [])[:3]})
    out.sort(key=lambda c: (-rank.get(c["exp"], 0), -int(c["date"][:4]) if c["date"][:4].isdigit() else 0, c["id"]))
    return out[:2000]


def people(report: ScanReport, graph: dict, creds: list[dict[str, Any]]) -> dict[str, Any]:
    """Staff roster for organisation cases: current/former status, role, dates, address, exposure."""
    from echoint.core.exposure import apply_pattern, email_pattern

    staff = [f for f in report.results.of_kind("person") if f.data.get("status")]
    if not staff:
        return {"rows": [], "pattern": "", "domain": ""}
    domain = report.target if report.target_type.value == "domain" else ""
    pat = email_pattern(list(report.results), domain) if domain else None
    addr_of: dict[str, list[tuple[str, str]]] = {}
    for e2 in graph["edges"]:
        if e2["rel"] in ("uses_email", "has_email") and e2["src"].startswith("person:"):
            addr_of.setdefault(split_node(e2["src"])[1], []).append((split_node(e2["dst"])[1], e2["confidence"]))
    by_id: dict[str, list[dict]] = {}
    for c in creds:
        by_id.setdefault(c["id"], []).append(c)
    rows = []
    for f in staff:
        emails = [{"v": v, "c": c, "p": False} for v, c in addr_of.get(f.value, [])[:3]]
        if not emails and pat and (guess := apply_pattern(f.value, pat[0], domain)):
            emails = [{"v": guess, "c": "low", "p": True}]
        exp = [c for em in emails for c in by_id.get(em["v"], [])]
        rows.append({"name": f.value, "role": str(f.data.get("role") or ""), "status": f.data.get("status"),
                     "basis": str(f.data.get("status_basis") or ""),
                     "org": str(f.data.get("organization") or ""), "first": str(f.data.get("first_seen") or ""),
                     "last": str(f.data.get("last_seen") or ""), "c": _conf(f) or "medium",
                     "src": [s.strip() for s in str(f.data.get("context") or "").split("·")[-1].split(",") if s.strip()],
                     "img": safe_img(f), "u": safe_url(f.data.get("profile") or (f.data.get("evidence_urls") or [""])[0]),
                     "emails": emails, "exposure": [{"b": c["breach"], "e": c["exp"], "l": c["label"], "d": c["date"]}
                                                    for c in exp[:6]]})
    order = {"current": 0, "unknown": 1, "former": 2}
    rows.sort(key=lambda r: (order.get(r["status"], 3), not r["exposure"], -CONFIDENCE_RANK.get(r["c"], 0), r["name"]))
    return {"rows": rows[:1000], "pattern": f"{pat[0]}@{domain}" if pat else "", "domain": domain}


def build_view(report: ScanReport) -> dict[str, Any]:
    graph = build_graph(report)
    findings = report.results.sorted()
    index = {id(f): i for i, f in enumerate(findings)}
    rows = [{"k": f.kind, "v": label(f)[:400], "d": _CONF_PREFIX.sub("", detail(f))[:600], "s": f.severity, "c": _conf(f),
             "src": f.sources[:6], "t": f.target or "", "u": safe_url(link_for(f)), "a": safe_img(f)}
            for f in findings]

    node_img: dict[str, str] = {}
    for f in findings:
        img = safe_img(f)
        if img and f.kind in ("account", "profile"):
            node_img.setdefault(node_id(f.kind, f.value), img)
    ident = identity(report, graph)
    root = node_id(report.target_type, report.target)
    if ident["avatars"] and ident["avatars"][0]["conf"] in ("high", "confirmed"):
        node_img.setdefault(root, ident["avatars"][0]["img"])

    edges = key_relations(graph, limit=MAX_GRAPH_EDGES) if len(graph["edges"]) > MAX_GRAPH_EDGES else graph["edges"]
    keep = {n for edge in edges for n in (edge["src"], edge["dst"])} | {root}
    def short(text: str) -> str:
        return re.sub(r"^https?://(?:www\.)?", "", text).rstrip("/")[:80]

    nodes = [{"id": n["id"], "kind": n["kind"], "label": short(n["label"]), "root": n["root"], "sev": n["severity"],
              "img": node_img.get(n["id"], "")} for n in graph["nodes"] if n["id"] in keep]

    ranked = key_relations(graph, limit=5000)
    infra = [e2 for e2 in graph["edges"] if e2["rel"] in ("resolves_to", "announced_by", "has_subdomain")]
    rels = [{"s": r["src"], "r": REL_LABELS.get(r["rel"], r["rel"]), "d": r["dst"], "c": r["confidence"],
             "e": "; ".join(r["evidence"])[:240], "x": r["sources"] != ["derived"], "w": window(r.get("data") or {}),
             "rt": str((r.get("data") or {}).get("role_type") or "")}
            for r in (ranked + infra)[:5000]]

    archive = None
    for f in report.results.of_kind("archive"):
        archive = {"years": sorted(set(f.data.get("years_with_captures") or [])),
                   "first": f.data.get("first_capture"), "last": f.data.get("last_capture")}
        break

    kinds: dict[str, int] = {}
    for f in findings:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1
    slug = re.sub(r"[^a-z0-9]+", "-", report.target.lower()).strip("-")[:40]
    creds = credentials(report, graph)
    staff = people(report, graph, creds)
    return {
        "tool": "ECHOINT", "version": report.tool_version, "target": report.target, "type": report.target_type.value,
        "slug": f"case-{slug}", "purpose": str(report.options.get("purpose") or ""),
        "started": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report.started)),
        "duration": round(report.duration), "score": exposure_score(report),
        "sources": len({s for f in findings for s in f.sources}),
        "findings": rows, "highlights": [index[id(f)] for f in highlights(report, 8)],
        "relations": rels, "graph": {"nodes": nodes, "edges": [{"src": x["src"], "dst": x["dst"], "rel": x["rel"],
                                                                 "confidence": x["confidence"]} for x in edges]},
        "modules": [{"n": r.name, "st": r.status, "f": r.findings, "t": round(r.duration, 1),
                     "e": (r.error or "; ".join(r.notes))[:240]} for r in sorted(report.runs, key=lambda r: (r.stage, r.name))],
        "identity": ident, "archive": archive, "people": staff, "credentials": creds,
        "kinds": [{"k": k, "t": KIND_TITLES.get(k, k), "n": n} for k, n in sorted(kinds.items(), key=lambda kv: -kv[1])],
        "kindTitles": KIND_TITLES, "colors": KIND_COLORS,
    }


def _json_for_script(data: Any) -> str:
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)
    return (text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def to_html(report: ScanReport) -> str:
    template = files("echoint.report").joinpath("console.html").read_text(encoding="utf-8")
    title = f"ECHOINT · {report.target}"
    return template.replace("__TITLE__", html.escape(title)).replace("__DATA__", _json_for_script(build_view(report)))
