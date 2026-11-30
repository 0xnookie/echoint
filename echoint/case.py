"""Case handling: merge scans into one investigation, query saved reports, automatic pivoting."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

from echoint import __version__
from echoint.core.engine import Observer, run_scan
from echoint.core.graph import build_graph, derive_relations
from echoint.core.models import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    Finding,
    ModuleRun,
    Relation,
    ResultSet,
    ScanReport,
    TargetType,
    node_id,
)
from echoint.modules.base import Context, PersonHints
from echoint.report.common import detail, label, relation_line


def load_report(path: str | Path) -> ScanReport:
    with open(path, encoding="utf-8") as fh:
        return ScanReport.from_dict(json.load(fh))


def merge_reports(reports: list[ScanReport], title: str | None = None) -> ScanReport:
    """Combine several scans into one case. Findings of secondary scans are attributed to their target."""
    if not reports:
        raise ValueError("nothing to merge")
    main = reports[0]
    case = ScanReport(target=title or main.target, target_type=main.target_type, tool_version=__version__,
                      options={**main.options, "merged_from": [f"{r.target_type.value}:{r.target}" for r in reports]})
    case.started = min(r.started for r in reports)
    case.finished = max((r.finished or r.started) for r in reports)
    main_root = node_id(main.target_type, main.target)
    for r in reports:
        # re-runs of the main target (e.g. a first pass and an enriched pass) are not pivots
        is_main = r is main or (r.target == main.target and r.target_type is main.target_type)
        # derived relations are computed per scan, so ownership (scan target -> finding) stays correct;
        # they never merge into (and so never "corroborate") an explicit edge between the same nodes
        explicit = {(x.src, x.dst) for x in r.results.relations}
        for rel in r.results.relations:
            case.results.add_relation(_copy_rel(rel))
        for rel in derive_relations(r):
            if (rel.src, rel.dst) not in explicit:
                case.results.add_relation(_copy_rel(rel))
        for f in r.results:
            g = Finding(kind=f.kind, value=f.value, source="", data=dict(f.data), severity=f.severity,
                        target=f.target if (is_main or f.target) else r.target, sources=list(f.sources),
                        observed_first=f.observed_first, observed_last=f.observed_last)
            case.results.add(g)
        if not is_main:
            sub_root = node_id(r.target_type, r.target)
            if sub_root != main_root and not any(x.dst == sub_root for x in case.results.relations):
                case.results.add_relation(Relation(main_root, "pivot", sub_root, "merge", "low",
                                                   evidence=["scanned as part of this case"]))
        for run in r.runs:
            name = run.name if is_main else f"{run.name} [{r.target}]"
            taken = {x.name for x in case.runs}
            if name in taken:  # same module from a re-run of the same target
                n = 2
                while f"{name} #{n}" in taken:
                    n += 1
                name = f"{name} #{n}"
            case.runs.append(ModuleRun(name=name, status=run.status, findings=run.findings, new=run.new,
                                       duration=run.duration, error=run.error, notes=run.notes, stage=run.stage))
    return case


def _copy_rel(r: Relation) -> Relation:
    return Relation(src=r.src, rel=r.rel, dst=r.dst, source="", confidence=r.confidence, evidence=list(r.evidence),
                    data=dict(r.data), sources=list(r.sources))


def query_report(report: ScanReport, *, kinds: list[str] | None = None, min_severity: str = "info",
                 min_confidence: str | None = None, grep: str | None = None, target: str | None = None,
                 limit: int = 0) -> list[Finding]:
    out = []
    for f in report.results.sorted():
        if kinds and f.kind not in kinds:
            continue
        if SEVERITY_RANK[f.severity] < SEVERITY_RANK[min_severity]:
            continue
        if min_confidence:
            conf = f.data.get("confidence")
            if conf is None or CONFIDENCE_RANK.get(conf, -1) < CONFIDENCE_RANK[min_confidence]:
                continue
        if target and (f.target or report.target) != target:
            continue
        if grep and grep.lower() not in f"{f.value} {json.dumps(f.data, default=str)}".lower():
            continue
        out.append(f)
        if limit and len(out) >= limit:
            break
    return out


def format_findings(report: ScanReport, findings: list[Finding], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps([f.to_dict() for f in findings], indent=2, ensure_ascii=False, default=str)
    lines = []
    for f in findings:
        tgt = f.target or report.target
        if fmt == "tsv":
            lines.append("\t".join([f.kind, label(f), f.severity, tgt, ",".join(f.sources), detail(f)]))
        else:
            lines.append(f"[{f.severity:<8}] {f.kind:<12} {label(f)}  |  {detail(f)}  |  {', '.join(f.sources)}"
                         + (f"  |  target={tgt}" if f.target else ""))
    return "\n".join(lines)


def format_relations(report: ScanReport, min_confidence: str | None = None, include_derived: bool = True,
                     fmt: str = "text") -> str:
    graph = build_graph(report)
    edges = graph["edges"]
    if min_confidence:
        edges = [e for e in edges if CONFIDENCE_RANK[e["confidence"]] >= CONFIDENCE_RANK[min_confidence]]
    if not include_derived:
        edges = [e for e in edges if e["sources"] != ["derived"]]
    if fmt == "json":
        return json.dumps({"nodes": graph["nodes"], "edges": edges}, indent=2, ensure_ascii=False)
    return "\n".join(relation_line(e) for e in edges)


def summarize(report: ScanReport) -> str:
    """Compact overview for agents: counts, highlights, top entities, failed modules."""
    from echoint.report.common import exposure_score, highlights, key_relations

    by_kind: dict[str, int] = {}
    for f in report.results:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
    graph = build_graph(report)
    lines = [f"target: {report.target} ({report.target_type.value})",
             f"findings: {len(report.results)}  entities: {len(graph['nodes'])}  relations: {len(graph['edges'])}  "
             f"exposure: {exposure_score(report)}/100",
             "by kind: " + ", ".join(f"{k}={v}" for k, v in sorted(by_kind.items(), key=lambda kv: -kv[1]))]
    hl = highlights(report, limit=10)
    if hl:
        lines.append("highlights:")
        lines += [f"  [{f.severity}] {label(f)}" + (f" ({f.target})" if f.target else "") + f" - {detail(f)[:140]}"
                  for f in hl]
    rels = [r for r in key_relations(graph, 25) if r["sources"] != ["derived"]]
    if rels:
        lines.append("key relations:")
        lines += [f"  {relation_line(r)[:220]}" for r in rels]
    failed = [f"{r.name}: {r.error}" for r in report.runs if r.status in ("error", "timeout")]
    skipped = [f"{r.name}: {r.error}" for r in report.runs if r.status == "skipped"]
    if failed:
        lines.append("failed modules: " + " | ".join(failed)[:600])
    if skipped:
        lines.append("skipped modules: " + " | ".join(skipped)[:600])
    return "\n".join(lines)


# --- automatic investigation -------------------------------------------------------------

GOOD = {"high", "confirmed"}  # automatic pivots only follow strong identifiers
NOREPLY = ("noreply", "no-reply", "users.noreply.github.com")


def next_pivots(report: ScanReport, done: set[tuple[TargetType, str]]) -> list[tuple[TargetType, str, str]]:
    """Strong identifiers worth a dedicated scan: (type, value, reason)."""
    out: list[tuple[TargetType, str, str]] = []
    for f in report.results:
        if f.kind == "email" and not any(n in f.value for n in NOREPLY):
            conf = f.data.get("confidence")
            ctx = str(f.data.get("context", ""))
            if f.data.get("probable") or conf == "low":
                continue   # pattern-built or ambiguous (namesakes): a lead, not a pivot
            strong = (conf in GOOD or bool(f.data.get("verified_by")) or "commit" in ctx or "Gravatar" in ctx
                      or "GPG" in ctx or "PGP" in ctx)
            if strong and report.target_type is not TargetType.DOMAIN:
                out.append((TargetType.EMAIL, f.value, f"email ({ctx or conf})"))
        if f.kind in ("account", "profile"):
            handle = f.data.get("username")
            site = f.data.get("site", "")
            strong = f.data.get("confidence") in GOOD or f.data.get("verified") or "Keybase" in str(f.data.get("evidence"))
            if handle and strong and site in {"GitHub", "Twitter / X", "Instagram", "Keybase", "Reddit", "TikTok",
                                              "Medium", "MySpace", "github", "twitter", "reddit"}:
                out.append((TargetType.USERNAME, str(handle).lstrip("@"), f"{site} handle"))
    if report.target_type is TargetType.ORGANIZATION:
        # a company found only in registers: the website its register entry names gets a full domain scan
        for r in report.results.relations:
            if r.rel == "has_domain" and r.confidence in GOOD and r.dst.startswith("domain:"):
                out.append((TargetType.DOMAIN, r.dst.split(":", 1)[1], "website named in the company register"))
    seen, unique = set(), []
    for t, v, why in out:
        key = (t, v.lower())
        if key in seen or key in done:
            continue
        seen.add(key)
        unique.append((t, v, why))
    return unique


async def investigate(seed: str, ttype: TargetType, make_ctx: Callable[[], Context], *, depth: int = 2,
                      max_scans: int = 8, observer: Observer | None = None,
                      log: Callable[[str], None] = lambda m: None) -> ScanReport:
    """Scan the seed, then follow strong identifiers (emails, handles) breadth-first up to *depth*."""
    reports: list[ScanReport] = []
    done: set[tuple[TargetType, str]] = {(ttype, seed.lower())}
    frontier: list[tuple[TargetType, str, int]] = [(ttype, seed, 0)]
    scans = 0
    staff_done: set[str] = set()   # employer sites whose staff an earlier scan already listed (colleagues)
    while frontier and scans < max_scans:
        t, value, level = frontier.pop(0)
        ctx = make_ctx()
        if t is not TargetType.PERSON:
            ctx.options.person = PersonHints()
        if t is TargetType.DOMAIN and value.lower() in staff_done:
            ctx.options.exclude = [*ctx.options.exclude, "employees", "org-profile"]
        log(f"scan {scans + 1}/{max_scans}: {t.value} {value} (depth {level})")
        report = await run_scan(value, t, ctx, observer)
        reports.append(report)
        scans += 1
        staff_done |= {str(d).lower() for f in report.results if f.kind == "info"
                       for d in f.data.get("staff_domains") or []}
        if level + 1 > depth:
            continue
        # identifiers already pivoted inside this scan (e.g. by person-pivot) are not rescanned
        for f in report.results:
            if f.target:
                done.add((TargetType.EMAIL if "@" in f.target else TargetType.USERNAME, f.target.lower()))
        for nt, nv, why in next_pivots(report, done):
            done.add((nt, nv.lower()))
            frontier.append((nt, nv, level + 1))
            log(f"  queued {nt.value} {nv} ({why})")
    if frontier:
        log(f"stopped after {scans} scans; {len(frontier)} pivot(s) not followed (raise --max-scans)")
    case = merge_reports(reports)
    case.options["investigation"] = {"depth": depth, "max_scans": max_scans, "scans": scans,
                                     "unfollowed": [f"{t.value}:{v}" for t, v, _ in frontier]}
    case.finished = time.time()
    return case
