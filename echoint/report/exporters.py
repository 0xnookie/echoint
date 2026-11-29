"""JSON, CSV and Markdown exporters."""

from __future__ import annotations

import csv
import io
import json
import time

from echoint.core.graph import build_graph
from echoint.core.models import ScanReport
from echoint.report.common import KIND_TITLES, detail, exposure_score, highlights, key_relations, label, relation_line


def to_json(report: ScanReport) -> str:
    data = report.to_dict()
    data["summary"]["exposure_score"] = exposure_score(report)
    graph = build_graph(report)
    data["summary"]["entities"] = len(graph["nodes"])
    data["summary"]["relations"] = len(graph["edges"])
    data["graph"] = graph
    return json.dumps(data, indent=2, ensure_ascii=False, default=str)


def to_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "value", "severity", "target", "sources", "detail", "data"])
    for f in report.results.sorted():
        data = {k: v for k, v in f.data.items() if k != "avatar_data"}  # keep embedded images out of CSV
        w.writerow([f.kind, f.value, f.severity, f.target or report.target, ";".join(f.sources), detail(f),
                    json.dumps(data, ensure_ascii=False, default=str)])
    return buf.getvalue()


def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: ScanReport) -> str:
    out = [
        f"# ECHOINT report: {report.target}",
        "",
        f"- **Target type:** {report.target_type.value}",
        f"- **Scanned:** {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(report.started))}"
        f" ({report.duration:.0f}s)",
        f"- **Findings:** {len(report.results)}  ·  **Exposure score:** {exposure_score(report)}/100",
    ]
    if report.options.get("purpose"):
        out.append(f"- **Purpose:** {_md(report.options['purpose'])}")
    out.append("")
    graph = build_graph(report)
    rels = key_relations(graph, limit=80)
    if rels:
        out += ["## Key relationships", ""]
        out += [f"- {_md(relation_line(r))}" for r in rels]
        out.append("")
    hl = highlights(report)
    if hl:
        out += ["## Highlights", ""]
        for f in hl:
            tgt = f" ({f.target})" if f.target else ""
            out.append(f"- **{f.severity.upper()}** {_md(label(f))}{tgt} - {_md(detail(f))}")
        out.append("")
    for kind, items in report.results.by_kind().items():
        out += [f"## {KIND_TITLES.get(kind, kind)} ({len(items)})", ""]
        pivot = any(f.target for f in items)
        header = "| Value | Details | Severity |" + (" Target |" if pivot else "") + " Sources |"
        out += [header, "|" + "---|" * (header.count("|") - 1)]
        for f in items:
            row = f"| {_md(label(f))} | {_md(detail(f))} | {f.severity} |"
            if pivot:
                row += f" {_md(f.target or '')} |"
            row += f" {_md(', '.join(f.sources))} |"
            out.append(row)
        out.append("")
    out += ["## Modules", "", "| Module | Status | Findings | Time | Notes |", "|---|---|---|---|---|"]
    for r in report.runs:
        note = r.error or "; ".join(r.notes)
        out.append(f"| {r.name} | {r.status} | {r.findings} | {r.duration:.1f}s | {_md(note)} |")
    out.append("")
    return "\n".join(out)
