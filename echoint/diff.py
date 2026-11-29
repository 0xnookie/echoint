"""What changed between two scans of the same target (repeated self-audits, monitoring)."""

from __future__ import annotations

from typing import Any

from echoint.core.models import CONFIDENCE_RANK, SEVERITY_RANK, ScanReport


def _key(f) -> tuple[str, str, str]:
    return (f.kind, f.value, f.target or "")


def diff_reports(old: ScanReport, new: ScanReport) -> dict[str, Any]:
    """Findings and relations added, removed or changed (severity / confidence) from *old* to *new*."""
    a = {_key(f): f for f in old.results}
    b = {_key(f): f for f in new.results}
    added = [b[k] for k in b.keys() - a.keys()]
    removed = [a[k] for k in a.keys() - b.keys()]
    changed = []
    for k in a.keys() & b.keys():
        fo, fn = a[k], b[k]
        co, cn = fo.data.get("confidence") or "", fn.data.get("confidence") or ""
        if fo.severity != fn.severity or co != cn:
            changed.append({"finding": fn, "severity": (fo.severity, fn.severity), "confidence": (co, cn)})
    ra = {r.key: r for r in old.results.relations}
    rb = {r.key: r for r in new.results.relations}
    order = lambda f: (-SEVERITY_RANK[f.severity], f.kind, f.value)  # noqa: E731
    return {
        "from": old.started, "to": new.started,
        "added": sorted(added, key=order), "removed": sorted(removed, key=order),
        "changed": sorted(changed, key=lambda c: order(c["finding"])),
        "relations_added": [rb[k] for k in rb.keys() - ra.keys()],
        "relations_removed": [ra[k] for k in ra.keys() - rb.keys()],
    }


def worsened(change: dict) -> bool:
    so, sn = change["severity"]
    co, cn = change["confidence"]
    return SEVERITY_RANK[sn] > SEVERITY_RANK[so] or CONFIDENCE_RANK.get(cn, -1) > CONFIDENCE_RANK.get(co, -1)
