import asyncio
import json

import pytest

from echoint.cli import build_parser, main
from echoint.core.engine import SelectionError, run_scan, select_modules
from echoint.core.http import SourceError
from echoint.core.models import Finding, Kind, ScanReport, TargetType
from echoint.modules.base import Module, ScanOptions
from echoint.report import write_report
from echoint.report.exporters import to_csv, to_json, to_markdown
from echoint.report.html import to_html


class _Good(Module):
    name = "t-good"
    targets = (TargetType.DOMAIN,)

    async def run(self, target, ctx):
        yield self.F(Kind.SUBDOMAIN, "a." + target)
        yield self.F(Kind.SUBDOMAIN, "a." + target)  # duplicate merges


class _Bad(Module):
    name = "t-bad"
    targets = (TargetType.DOMAIN,)

    async def run(self, target, ctx):
        yield self.F(Kind.INFO, "partial")
        raise SourceError("upstream exploded")


class _Slow(Module):
    name = "t-slow"
    targets = (TargetType.DOMAIN,)
    timeout = 0.2

    async def run(self, target, ctx):
        yield self.F(Kind.INFO, "before sleep")
        await asyncio.sleep(5)
        yield self.F(Kind.INFO, "never")


class _Stage2(Module):
    name = "t-stage2"
    targets = (TargetType.DOMAIN,)
    stage = 2

    async def run(self, target, ctx):
        n = len(ctx.results.of_kind(Kind.SUBDOMAIN))
        yield self.F(Kind.INFO, f"saw {n} subdomains")


@pytest.fixture
def fake_registry(monkeypatch):
    import echoint.core.engine as engine

    reg = {c.name: c for c in (_Good, _Bad, _Slow, _Stage2)}
    monkeypatch.setattr(engine, "REGISTRY", reg)
    return reg


def test_run_scan_collects_errors_timeouts_and_stages(make_ctx, fake_registry):
    ctx = make_ctx()
    report = asyncio.run(run_scan("example.com", TargetType.DOMAIN, ctx))
    runs = {r.name: r for r in report.runs}
    assert runs["t-good"].status == "ok" and runs["t-good"].findings == 2 and runs["t-good"].new == 1
    assert runs["t-bad"].status == "error" and "exploded" in runs["t-bad"].error
    assert runs["t-slow"].status == "timeout"
    values = {f.value for f in report.results}
    assert {"partial", "before sleep", "saw 1 subdomains"} <= values and "never" not in values


def test_selection_rules(make_ctx, fake_registry):
    ctx = make_ctx(options=ScanOptions(sources=["t-good"]))
    mods, _ = select_modules(TargetType.DOMAIN, ctx)
    assert [m.name for m in mods] == ["t-good", "t-stage2"]  # enrichment stages still follow flags
    with pytest.raises(SelectionError):
        select_modules(TargetType.DOMAIN, make_ctx(options=ScanOptions(sources=["nope"])))
    ctx = make_ctx(options=ScanOptions(exclude=["t-bad", "t-slow"]))
    assert sorted(m.name for m in select_modules(TargetType.DOMAIN, ctx)[0]) == ["t-good", "t-stage2"]


def test_real_registry_respects_keys_and_passive(make_ctx):
    ctx = make_ctx(options=ScanOptions(passive=True))
    mods, skipped = select_modules(TargetType.DOMAIN, ctx)
    names = {m.name for m in mods}
    reasons = {r.name: r.error for r in skipped}
    assert "crawler" not in names and "--passive" in reasons["crawler"]
    assert "hunter" not in names and "hunter" in reasons["hunter"]
    assert "email-pivot" not in names  # opt-in
    ctx = make_ctx(options=ScanOptions(pivot=True, resolve=False), keys={"hunter": "x"})
    names = {m.name for m in select_modules(TargetType.DOMAIN, ctx)[0]}
    assert {"email-pivot", "hunter", "crawler"} <= names and "resolve" not in names


def _sample_report() -> ScanReport:
    r = ScanReport(target="example.com", target_type=TargetType.DOMAIN, tool_version="test")
    r.results.add(Finding("subdomain", "www.example.com", "crtsh", {"ips": ["1.2.3.4"]}))
    r.results.add(Finding("breach", "Adobe", "hibp", {"title": "Adobe <script>alert(1)</script>",
                                                       "data_classes": ["Passwords"]}, severity="high"))
    r.results.add(Finding("archive", "web.archive.org: example.com", "wayback",
                          {"years_with_captures": ["2002", "2020"], "first_capture": "2002-01-20"}))
    r.results.add(Finding("breach", "LinkedIn", "xon", severity="medium", target="bob@example.com"))
    r.finished = r.started + 3
    return r


def test_html_report_escapes_and_renders():
    page = to_html(_sample_report())
    assert "<script>alert(1)" not in page            # data is JSON with <, >, & escaped
    assert "\\u003cscript\\u003ealert(1)" in page
    assert "www.example.com" in page and 'id="echoint-data"' in page
    assert page.startswith("<!doctype html>") and "__DATA__" not in page and "__TITLE__" not in page


def test_console_view_model_sanitises_links_and_images():
    from echoint.report.html import build_view

    r = _sample_report()
    r.results.add(Finding("account", "https://github.com/x", "t", {"avatar": "javascript:alert(1)", "site": "GitHub"}))
    r.results.add(Finding("account", "https://y.example/u", "t", {"avatar_data": "data:image/svg+xml;base64,PHN2Zz4=",
                                                                  "avatar": "https://img.example/a.png"}))
    r.results.add(Finding("profile", "https://gravatar.com/z", "t", {"avatar_data": "data:image/png;base64,iVBORw0KGgo=",
                                                                     "confidence": "high", "site": "Gravatar"}))
    view = build_view(r)
    imgs = {f["v"]: f["a"] for f in view["findings"]}
    assert imgs["https://github.com/x"] == ""                     # javascript: rejected
    assert imgs["https://y.example/u"] == "https://img.example/a.png"  # svg data rejected, https fallback
    assert view["identity"]["avatars"][0]["img"].startswith("data:image/png")
    assert all(f["u"] == "" or f["u"].startswith("http") for f in view["findings"])
    json.dumps(view)  # serialisable


def test_json_csv_markdown_exports(tmp_path):
    report = _sample_report()
    data = json.loads(to_json(report))
    assert data["summary"]["total"] == 4 and data["summary"]["by_severity"]["high"] == 1
    assert data["findings"][0]["kind"] == "breach"  # severity-ranked kinds first
    csv_text = to_csv(report)
    assert csv_text.splitlines()[0].startswith("kind,value,severity")
    md = to_markdown(report)
    assert "## Data breaches (2)" in md and "| Target |" in md
    for ext in ("html", "json", "csv", "md"):
        assert write_report(report, tmp_path / f"r.{ext}").stat().st_size > 100
    with pytest.raises(ValueError):
        write_report(report, tmp_path / "r.xyz")


def test_cli_parser_and_sources(capsys):
    args = build_parser().parse_args(["domain", "example.com", "-s", "crtsh,dns", "--pivot", "-o", "a.html"])
    assert args.sources == ["crtsh", "dns"] and args.pivot and args.output == ["a.html"]
    assert main(["sources", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "wayback" in out and "hibp" in out
    assert main(["domain", "not a domain!", "--no-banner"]) == 2
