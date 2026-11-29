"""Report renderers."""

from __future__ import annotations

from pathlib import Path

from echoint.core.models import ScanReport

FORMATS = ("json", "html", "csv", "md", "graphml")


def write_report(report: ScanReport, path: str | Path, fmt: str | None = None) -> Path:
    path = Path(path)
    fmt = (fmt or path.suffix.lstrip(".") or "json").lower()
    if fmt == "markdown":
        fmt = "md"
    if fmt == "htm":
        fmt = "html"
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r} (use one of: {', '.join(FORMATS)})")
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        from echoint.report.exporters import to_json

        text = to_json(report)
    elif fmt == "csv":
        from echoint.report.exporters import to_csv

        text = to_csv(report)
    elif fmt == "md":
        from echoint.report.exporters import to_markdown

        text = to_markdown(report)
    elif fmt == "graphml":
        from echoint.core.graph import to_graphml

        text = to_graphml(report)
    else:
        from echoint.report.html import to_html

        text = to_html(report)
    path.write_text(text, encoding="utf-8", newline="\n" if fmt != "csv" else "")
    return path
