"""Rich terminal output: banner, live progress and result tables."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from echoint import __version__
from echoint.core.graph import build_graph
from echoint.core.models import ModuleRun, ScanReport
from echoint.report.common import (
    KIND_TITLES,
    REL_LABELS,
    detail,
    exposure_score,
    highlights,
    key_relations,
    label,
    node_label,
)

CONF_STYLE = {"confirmed": "bold green", "high": "green", "medium": "yellow", "low": "dim"}

BANNER = r"""
 ███████╗ ██████╗██╗  ██╗ ██████╗ ██╗███╗   ██╗████████╗
 ██╔════╝██╔════╝██║  ██║██╔═══██╗██║████╗  ██║╚══██╔══╝
 █████╗  ██║     ███████║██║   ██║██║██╔██╗ ██║   ██║
 ██╔══╝  ██║     ██╔══██║██║   ██║██║██║╚██╗██║   ██║
 ███████╗╚██████╗██║  ██║╚██████╔╝██║██║ ╚████║   ██║
 ╚══════╝ ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝"""

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
STAGE_NAMES = {1: "collection", 2: "resolution & pivots", 3: "enrichment & pivots"}


def banner(console: Console) -> None:
    console.print(Text(BANNER, style="bold magenta"), highlight=False)
    console.print(f"  [dim]digital footprint OSINT · v{__version__} · for authorised use only[/dim]\n")


class ConsoleObserver:
    """Shows a spinner with running modules and prints one line per finished module."""

    def __init__(self, console: Console, quiet: bool = False) -> None:
        self.console = console
        self.quiet = quiet
        self.running: set[str] = set()
        self._status = None

    def __enter__(self) -> "ConsoleObserver":
        if not self.quiet:
            self._status = self.console.status("starting…", spinner="dots")
            self._status.start()
        return self

    def __exit__(self, *exc) -> None:
        if self._status:
            self._status.stop()

    def _refresh(self) -> None:
        if self._status:
            names = ", ".join(sorted(self.running)) or "…"
            self._status.update(f"[bold]running[/bold] {escape(names)}")

    def stage_started(self, stage: int, names: list[str]) -> None:
        if not self.quiet:
            self.console.rule(f"[dim]stage {stage} · {STAGE_NAMES.get(stage, '')} · {len(names)} module(s)[/dim]",
                              style="dim")

    def module_started(self, name: str, stage: int) -> None:
        self.running.add(name)
        self._refresh()

    def module_finished(self, run: ModuleRun) -> None:
        self.running.discard(run.name)
        self._refresh()
        if self.quiet:
            return
        if run.status == "skipped":
            self.console.print(f"  [dim]–  {run.name:<20} skipped: {escape(run.error or '')}[/dim]")
            return
        mark = {"ok": "[green]✓[/green]", "timeout": "[yellow]⏱[/yellow]"}.get(run.status, "[red]✗[/red]")
        stats = f"{run.findings:>5} found  {run.new:>5} new  {run.duration:>6.1f}s"
        line = f"  {mark}  {run.name:<20} {stats}"
        if run.error:
            line += f"  [red]{escape(run.error[:110])}[/red]"
        elif run.notes:
            line += f"  [dim]{escape('; '.join(run.notes)[:110])}[/dim]"
        self.console.print(line, highlight=False)


def print_report(console: Console, report: ScanReport, max_rows: int = 40) -> None:
    results = report.results
    counts = results.severity_counts()
    console.print()
    sev_text = "  ".join(
        f"[{SEV_STYLE[s]}]{counts[s]} {s}[/{SEV_STYLE[s]}]" for s in ("critical", "high", "medium", "low", "info")
    )
    ok = sum(1 for r in report.runs if r.status == "ok")
    failed = [r.name for r in report.runs if r.status in ("error", "timeout")]
    summary = (
        f"[bold]{escape(report.target)}[/bold] ({report.target_type.value})\n"
        f"{len(results)} findings · exposure score [bold magenta]{exposure_score(report)}/100[/bold magenta] · "
        f"{report.duration:.0f}s · {ok} modules ok"
        + (f", [red]{len(failed)} failed[/red]" if failed else "")
        + f"\n{sev_text}"
    )
    console.print(Panel(summary, title="[bold]ECHOINT summary[/bold]", border_style="magenta", expand=False))

    hl = highlights(report)
    if hl:
        t = Table(title="Highlights", title_justify="left", show_lines=False, expand=True, title_style="bold")
        t.add_column("Severity", no_wrap=True)
        t.add_column("Finding", ratio=2, overflow="fold")
        t.add_column("Details", ratio=3, overflow="fold", style="dim")
        for f in hl:
            name = label(f) + (f"  ({f.target})" if f.target else "")
            t.add_row(Text(f.severity, style=SEV_STYLE[f.severity]), escape(name), escape(detail(f)))
        console.print(t)

    graph = build_graph(report)
    rels = [r for r in key_relations(graph, limit=max_rows or 10_000) if r["sources"] != ["derived"]]
    if rels:
        t = Table(title=f"Key relationships ({len(graph['edges'])} total, explicit shown)", title_justify="left",
                  expand=True, title_style="bold")
        t.add_column("From", ratio=2, overflow="fold")
        t.add_column("Relation", no_wrap=True)
        t.add_column("To", ratio=2, overflow="fold")
        t.add_column("Conf", no_wrap=True)
        t.add_column("Evidence", ratio=3, overflow="fold", style="dim")
        for r in rels:
            t.add_row(escape(node_label(r["src"])), REL_LABELS.get(r["rel"], r["rel"]), escape(node_label(r["dst"])),
                      Text(r["confidence"], style=CONF_STYLE.get(r["confidence"], "")),
                      escape("; ".join(r["evidence"])[:160]))
        console.print(t)

    for kind, items in results.by_kind().items():
        pivot = any(f.target for f in items)
        t = Table(title=f"{KIND_TITLES.get(kind, kind)} ({len(items)})", title_justify="left", expand=True,
                  title_style="bold")
        t.add_column("Value", ratio=3, overflow="fold")
        t.add_column("Details", ratio=4, overflow="fold", style="dim")
        if any(f.severity != "info" for f in items):
            t.add_column("Sev", no_wrap=True)
            show_sev = True
        else:
            show_sev = False
        if pivot:
            t.add_column("Target", ratio=2, overflow="fold")
        t.add_column("Sources", ratio=2, overflow="fold", style="dim")
        for f in items[:max_rows] if max_rows else items:
            row = [escape(label(f)), escape(detail(f))]
            if show_sev:
                row.append(Text(f.severity, style=SEV_STYLE[f.severity]))
            if pivot:
                row.append(escape(f.target or ""))
            row.append(escape(", ".join(f.sources)))
            t.add_row(*row)
        console.print(t)
        if max_rows and len(items) > max_rows:
            console.print(f"  [dim]… {len(items) - max_rows} more (use --all-rows or write a report with -o)[/dim]")
