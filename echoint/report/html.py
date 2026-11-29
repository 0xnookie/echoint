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
from echoint.core.models import CONFIDENCE_RANK, Finding, ScanReport, node_id, split_node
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
        if not img or img in seen:
            continue
        seen.add(img)
        site = f.data.get("site") or ("team page" if f.kind == "url" else f.kind)
        avatars.append({"img": img, "site": str(site), "conf": _conf(f) or "medium",
                        "label": label(f)[:120]})
    # low-confidence pictures (possible namesakes) go last; the page never shows one as "the" face
    avatars = [a for a in avatars if a["conf"] != "low"] + [a for a in avatars if a["conf"] == "low"]
    orgs, emails, locs = [], [], []
    employers = {e2["dst"] for e2 in graph["edges"] if e2["src"] == root and e2["rel"] in ("works_at", "officer_of")}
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
                         "conf": edge["confidence"], "ev": "; ".join(edge["evidence"])[:160]})
        elif kind == "email":
            emails.append({"v": value, "c": edge["confidence"]})
        elif kind == "location":
            locs.append(value)
    order = {"works at": 0, "officer of": 0, "worked at": 1, "studied at": 2, "affiliated with": 3}
    orgs.sort(key=lambda o: (order.get(o["rel"], 9), -CONFIDENCE_RANK.get(o["conf"], 0)))
    accounts = sum(1 for f in report.results if f.kind in ("account", "profile"))
    return {"avatars": avatars[:12], "orgs": orgs[:20], "emails": emails[:20], "locations": locs[:5],
            "accounts": accounts}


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

    rels = [{"s": r["src"], "r": REL_LABELS.get(r["rel"], r["rel"]), "d": r["dst"], "c": r["confidence"],
             "e": "; ".join(r["evidence"])[:240], "x": r["sources"] != ["derived"]}
            for r in key_relations(graph, limit=5000)]

    archive = None
    for f in report.results.of_kind("archive"):
        archive = {"years": sorted(set(f.data.get("years_with_captures") or [])),
                   "first": f.data.get("first_capture"), "last": f.data.get("last_capture")}
        break

    kinds: dict[str, int] = {}
    for f in findings:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1
    slug = re.sub(r"[^a-z0-9]+", "-", report.target.lower()).strip("-")[:40]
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
        "identity": ident, "archive": archive,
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
