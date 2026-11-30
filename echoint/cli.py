"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import copy
import getpass
import hashlib
import secrets
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from echoint import __version__
from echoint.config import API_KEYS, default_config_path, load_config, write_template
from echoint.core.dnsresolver import Resolver
from echoint.core.engine import SelectionError, describe_modules, run_scan
from echoint.core.http import DEFAULT_UA, HttpClient, SourceError
from echoint.core.models import ResultSet, TargetType
from echoint.core.targets import TargetError, detect, normalize
from echoint.case import format_findings, format_relations, investigate, load_report, merge_reports, query_report, summarize
from echoint.modules.base import Context, PersonHints, ScanOptions
from echoint.report import write_report
from echoint.report.console import ConsoleObserver, banner, print_report

EXAMPLES = """\
examples:
  echoint domain example.com -o report.html
  echoint domain example.com --pivot -o out/{target}.json -o out/{target}.html
  echoint domain example.com -s crtsh,wayback,dns --no-enrich
  echoint domain example.com --passive          # never touch the target's own servers
  echoint email someone@example.com
  echoint username johndoe -o johndoe.md
  echoint ip 203.0.113.7
  echoint company "ACME GmbH"                    # company registers only (Handelsregister, ...)
  echoint company "Example AS" --country no       # pick the register country explicitly
  echoint person "Jane Doe" --company "ACME" --domain acme.com --location Berlin
  echoint person "Jane Doe" --email jane@acme.com --profile https://www.linkedin.com/in/jane-doe
  echoint investigate "Jane Doe" --company ACME --depth 2 -o case/jane.html -o case/jane.json
  echoint show case/jane.json --summary            # compact view for humans and AI agents
  echoint show case/jane.json --relations --min-confidence medium
  echoint merge a.json b.json -o case.html         # combine scans into one case
  echoint console --cases cases/                   # web console: switch between all cases
  echoint scan <anything>                       # auto-detect the target type
  echoint password                              # k-anonymity check against Pwned Passwords
  echoint sources                               # list modules and API-key status
  echoint config --init                         # create a config file for API keys
  echoint install-skill                         # install the agent skill (user skills folder)
"""
SCAN_COMMANDS = ("scan", "domain", "email", "username", "ip", "person", "company", "investigate")


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    g = common.add_argument_group("global options")
    g.add_argument("-c", "--config", metavar="FILE", help="config file (default: auto-discovered echoint.toml)")
    g.add_argument("--proxy", metavar="URL", help="HTTP/SOCKS proxy, e.g. socks5://127.0.0.1:9050")
    g.add_argument("--timeout", type=float, metavar="SEC", help="per-request timeout (default 20)")
    g.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    g.add_argument("--nameserver", action="append", metavar="IP", help="DNS server to use (repeatable)")
    g.add_argument("--no-banner", action="store_true", help="hide the banner")
    g.add_argument("--no-color", action="store_true", help="disable colours")

    scan = argparse.ArgumentParser(add_help=False)
    s = scan.add_argument_group("scan options")
    s.add_argument("-s", "--sources", type=_csv, metavar="A,B", help="only run these collector modules")
    s.add_argument("-x", "--exclude", type=_csv, default=[], metavar="A,B", help="skip these modules")
    s.add_argument("-o", "--output", action="append", default=[], metavar="FILE",
                   help="write report (.html .json .csv .md .graphml); repeatable; supports {target} and {date}")
    s.add_argument("--passive", action="store_true", help="skip modules that contact the target directly")
    s.add_argument("--pivot", action="store_true", help="domain scans: breach-check harvested emails")
    s.add_argument("--no-resolve", action="store_true", help="domain scans: do not resolve discovered hosts")
    s.add_argument("--no-enrich", action="store_true", help="domain scans: skip ASN/port/CVE enrichment")
    s.add_argument("--limit", type=int, default=500, metavar="N", help="cap for bulky per-source results (500)")
    s.add_argument("--wayback-limit", type=int, default=10000, metavar="N", help="max archived URLs (10000)")
    s.add_argument("--max-resolve", type=int, default=2000, metavar="N", help="max hosts to resolve (2000)")
    s.add_argument("--max-enrich-ips", type=int, default=150, metavar="N", help="max IPs to enrich (150)")
    s.add_argument("--max-pivot", type=int, default=25, metavar="N", help="max emails to pivot on (25)")
    s.add_argument("--crawl-pages", type=int, default=25, metavar="N", help="max pages to crawl (25)")
    s.add_argument("--module-timeout", type=float, default=180.0, metavar="SEC", help="default per-module timeout")
    s.add_argument("--all-rows", action="store_true", help="print every row instead of the first 40 per table")
    s.add_argument("-q", "--quiet", action="store_true", help="no progress output, only the final summary")
    s.add_argument("--json", action="store_true", help="print the full JSON report to stdout (nothing else)")
    s.add_argument("--purpose", default="", metavar="TEXT", help="document why this target is assessed (in reports)")
    s.add_argument("--no-avatars", action="store_true", help="do not download/embed profile pictures")
    s.add_argument("--subject", choices=["self", "organisation", "public", "private", "unknown"], default=None,
                   help="who the target is; guards sensitive steps such as profile-picture comparison (default: from "
                        "--case, else unknown)")
    s.add_argument("--case", metavar="DIR", help="case folder: purpose and subject come from its meta.json; without -o "
                                                 "the report is saved there as NN-<command>-<target>.json")
    s.add_argument("--org", default="", metavar="NAME",
                   help="domain scans: organisation name for employee discovery (default: the website's name)")
    s.add_argument("--country", default="", metavar="CC", type=str.lower,
                   help="company register lookups: the company's ISO country code (de, fr, no, fi, cz, ch, gb, nl, ...)")
    s.add_argument("--scrape-search", action="store_true",
                   help="allow scraping Bing/DuckDuckGo when no search API key is configured (unreliable)")

    person = argparse.ArgumentParser(add_help=False)
    p = person.add_argument_group("person hints (known facts: seed lookups and raise match confidence)")
    p.add_argument("--email", action="append", default=[], metavar="ADDR", help="known email address (repeatable)")
    p.add_argument("--username", action="append", default=[], metavar="NAME", help="known username (repeatable)")
    p.add_argument("--profile", action="append", default=[], metavar="URL",
                   help="known profile URL, e.g. found with web search (repeatable)")
    p.add_argument("--page", action="append", default=[], metavar="URL",
                   help="public page that mentions the person: team/about page, imprint, partner listing, "
                        "register entry (repeatable; role, organisation and links are extracted)")
    p.add_argument("--company", default="", help="employer or organisation")
    p.add_argument("--domain", dest="person_domain", default="", metavar="DOMAIN",
                   help="employer email domain: enables verified address-pattern discovery")
    p.add_argument("--location", default="", help="city / region / country")
    p.add_argument("--check-usernames", action="store_true", help="also pivot on name-derived username guesses")

    parser = argparse.ArgumentParser(
        prog="echoint",
        description="ECHOINT - map the digital footprint of a person, domain, email address, username or IP.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"ECHOINT {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    helps = {
        "scan": "scan any target (type auto-detected)",
        "domain": "subdomains, emails, DNS, archives, breaches, infrastructure of a domain",
        "email": "breaches, infostealers, accounts and keys linked to an email address",
        "username": "accounts, archived profiles and leaks linked to a username",
        "ip": "ports, CVEs, ownership, geolocation and co-hosted domains of an IP",
    }
    for name, text in helps.items():
        parents = [scan, person, common] if name == "scan" else [scan, common]
        sp = sub.add_parser(name, parents=parents, help=text, description=text,
                            formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES)
        sp.add_argument("target")

    text = "a named person: profiles, employers, affiliations, archived pages, addresses, leaks"
    sp = sub.add_parser("person", parents=[scan, person, common], help=text, description=text,
                        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES)
    sp.add_argument("target", nargs="+", help='full name, e.g. "Jane Doe"')

    text = ("a company by its legal name: register entry, status, seat, officers and history from official company "
            "registers (Handelsregister, France, Norway, Finland, Czech Republic, UK, Switzerland, GLEIF, ...)")
    sp = sub.add_parser("company", parents=[scan, common], help=text, description=text,
                        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES)
    sp.add_argument("target", nargs="+", help='legal name, e.g. "ACME GmbH"')

    text = "automatic investigation: scan a seed, then follow strong identifiers (emails, handles)"
    inv = sub.add_parser("investigate", parents=[scan, person, common], help=text, description=text,
                         formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES)
    inv.add_argument("target", nargs="+", help="seed: name, email, username, domain or IP")
    inv.add_argument("--depth", type=int, default=2, help="pivot depth (default 2)")
    inv.add_argument("--max-scans", type=int, default=8, help="maximum number of scans (default 8)")

    show = sub.add_parser("show", parents=[common], help="query a saved JSON report (agent friendly)")
    show.add_argument("report", help="JSON report written with -o file.json")
    show.add_argument("--summary", action="store_true", help="compact overview: counts, highlights, key relations")
    show.add_argument("--kind", type=_csv, metavar="K,K", help="only these finding kinds (account,email,breach,...)")
    show.add_argument("--min-severity", default="info", choices=["info", "low", "medium", "high", "critical"])
    show.add_argument("--min-confidence", choices=["low", "medium", "high", "confirmed"])
    show.add_argument("--grep", metavar="TEXT", help="only findings containing TEXT")
    show.add_argument("--target", dest="for_target", metavar="VALUE", help="only findings about this (pivot) target")
    show.add_argument("--relations", action="store_true", help="list relationships instead of findings")
    show.add_argument("--explicit", action="store_true", help="with --relations: hide derived edges")
    show.add_argument("--limit", type=int, default=0, metavar="N")
    show.add_argument("--format", default="text", choices=["text", "tsv", "json"])

    mg = sub.add_parser("merge", parents=[common], help="merge JSON reports into one case report")
    mg.add_argument("reports", nargs="+", help="JSON reports (the first one is the main target)")
    mg.add_argument("-o", "--output", action="append", required=True, metavar="FILE",
                    help="output file(s): .html .json .md .csv .graphml")
    mg.add_argument("--title", help="case title (default: first report's target)")

    cs = sub.add_parser("case", parents=[common], help="document a case: purpose, subject, authorisation, retention")
    csub = cs.add_subparsers(dest="case_action", metavar="ACTION")
    csub.required = True
    ci = csub.add_parser("init", help="write meta.json for a case folder (do this before the first scan)")
    ci.add_argument("dir")
    ci.add_argument("--purpose", required=True, help="why the target is researched")
    ci.add_argument("--subject", required=True, choices=["self", "organisation", "public", "private", "unknown"])
    ci.add_argument("--authorisation", default="", help="engagement, ticket or letter reference, or own data")
    ci.add_argument("--legal-basis", default="", help="e.g. GDPR Art. 6(1)(f) legitimate interest")
    ci.add_argument("--lia", default="", help="legitimate-interest assessment notes")
    ci.add_argument("--retention", type=int, default=90, metavar="DAYS", help="delete after N days (0 = keep; default 90)")
    ci.add_argument("--notice", default="", help="Art. 14 information status")
    ci.add_argument("--title", default="")
    ci.add_argument("--force", action="store_true", help="replace an existing meta.json")
    cshow = csub.add_parser("show", help="print a case's meta.json")
    cshow.add_argument("dir")

    pr = sub.add_parser("prune", parents=[common], help="delete cases whose retention date has passed")
    pr.add_argument("--cases", default="cases", metavar="DIR")
    pr.add_argument("--yes", action="store_true", help="really delete (default: only list)")

    df = sub.add_parser("diff", parents=[common], help="what changed between two JSON reports of the same target")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--format", default="text", choices=["text", "json"])

    vr = sub.add_parser("verify-report", parents=[common],
                        help="check a written report against its case: unsupported links, over-claims, credentials")
    vr.add_argument("report", help="Markdown/text report")
    vr.add_argument("--case", required=True, metavar="CASE.json", help="the merged case JSON")
    vr.add_argument("--allow-url", action="append", default=[], metavar="URL",
                    help="reference URLs that are not evidence (e.g. guidance links); repeatable")

    co = sub.add_parser("console", parents=[common], help="open the multi-case web console (switch between cases)")
    co.add_argument("--cases", default="cases", metavar="DIR",
                    help="folder with one sub-folder per case (default ./cases)")
    co.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1 - cases hold personal data)")
    co.add_argument("--port", type=int, default=8765)
    co.add_argument("--no-open", action="store_true", help="do not open a browser")

    sk = sub.add_parser("install-skill", parents=[common], help="install the ECHOINT agent skill (SKILL.md)")
    sk.add_argument("--dir", metavar="PATH",
                    help="skills directory (default: your user skills folder; a project skills folder for one project)")
    sk.add_argument("--force", action="store_true", help="overwrite an existing skill")
    sk.add_argument("--print", dest="print_only", action="store_true", help="print the skill instead of installing")

    pw = sub.add_parser("password", parents=[common], help="check a password against HIBP Pwned Passwords")
    pw.add_argument("--stdin", action="store_true", help="read the password from stdin instead of prompting")

    src = sub.add_parser("sources", parents=[common], help="list modules and API key status")
    src.add_argument("-t", "--type", choices=[t.value for t in TargetType], help="only modules for this target type")

    st = sub.add_parser("sites", parents=[common], help="list username sites (--verify tests every detector)")
    st.add_argument("--verify", action="store_true", help="check each site with a known and a random username")

    cfg = sub.add_parser("config", parents=[common], help="show configuration or create a config file")
    cfg.add_argument("--init", action="store_true", help="write a config template")
    cfg.add_argument("--path", metavar="FILE", help="where to write the template (with --init)")
    cfg.add_argument("--force", action="store_true", help="overwrite an existing file")
    return parser


def _console(args: argparse.Namespace) -> Console:
    width = None if sys.stdout.isatty() else 150  # piped/redirected output: don't squeeze tables to 80 cols
    return Console(no_color=getattr(args, "no_color", False), highlight=False, width=width)


def _http(args: argparse.Namespace, cfg) -> HttpClient:
    st = cfg.settings
    return HttpClient(
        timeout=float(args.timeout or st.get("timeout") or 20),
        proxy=args.proxy or st.get("proxy") or None,
        verify=not args.insecure and bool(st.get("verify_tls", True)),
        user_agent=st.get("user_agent") or DEFAULT_UA,
        concurrency=int(st.get("concurrency") or 25),
    )


def _resolver(args: argparse.Namespace, cfg) -> Resolver:
    return Resolver(nameservers=args.nameserver or cfg.settings.get("nameservers") or None)


def _output_path(template: str, target: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "-_.@" else "_" for c in target)
    return Path(template.replace("{target}", safe).replace("{date}", time.strftime("%Y%m%d-%H%M%S")))


def _options(args: argparse.Namespace) -> ScanOptions:
    hints = PersonHints(
        emails=[e.strip().lower() for e in getattr(args, "email", []) or []],
        usernames=[u.strip().lstrip("@") for u in getattr(args, "username", []) or []],
        profiles=[u.strip() for u in getattr(args, "profile", []) or []],
        pages=[u.strip() for u in getattr(args, "page", []) or []],
        company=getattr(args, "company", "") or "", domain=(getattr(args, "person_domain", "") or "").lower(),
        location=getattr(args, "location", "") or "", check_usernames=getattr(args, "check_usernames", False),
    )
    return ScanOptions(
        sources=args.sources, exclude=args.exclude, passive=args.passive, resolve=not args.no_resolve,
        enrich=not args.no_enrich, pivot=args.pivot, limit=args.limit, wayback_limit=args.wayback_limit,
        max_resolve=args.max_resolve, max_enrich_ips=args.max_enrich_ips, max_pivot=args.max_pivot,
        crawl_pages=args.crawl_pages, module_timeout=args.module_timeout, scrape_search=args.scrape_search,
        person=hints, purpose=args.purpose, avatars=not args.no_avatars, org_name=args.org,
        country=getattr(args, "country", "") or "",
        subject=args.subject or "unknown",
    )


def _resolve_target(args: argparse.Namespace) -> tuple[TargetType, str]:
    raw = " ".join(args.target) if isinstance(args.target, list) else args.target
    if args.command in ("scan", "investigate"):
        ttype = detect(raw)
    elif args.command == "company":
        ttype = TargetType.ORGANIZATION
    else:
        ttype = TargetType(args.command)
    return ttype, normalize(raw, ttype)


def _emit_outputs(console: Console, report, outputs: list[str], target: str, quiet_json: bool) -> None:
    for template in outputs:
        path = _output_path(template, target)
        try:
            written = write_report(report, path)
        except (OSError, ValueError) as exc:
            print(f"could not write {path}: {exc}", file=sys.stderr)
            continue
        msg = f"report written: {written.resolve()}"
        if quiet_json:
            print(msg, file=sys.stderr)
        else:
            console.print(f"[green]report written:[/green] {escape(str(written.resolve()))}")


async def _scan(args: argparse.Namespace, console: Console) -> int:
    try:
        ttype, target = _resolve_target(args)
    except TargetError as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}")
        return 2
    cfg = load_config(args.config)
    options = _options(args)
    if args.case:
        from echoint.casemeta import load_meta

        meta = load_meta(args.case)
        if meta is None:
            console.print(f"[yellow]note:[/yellow] {escape(args.case)} has no meta.json - document the case with "
                          f"`echoint case init {escape(args.case)} --purpose ... --subject ...`")
        else:
            options.purpose = options.purpose or meta.purpose
            if args.subject is None:
                options.subject = meta.subject
        if not args.output:
            args.output = [str(_next_case_file(Path(args.case), args.command, target))]
    if ttype is not TargetType.PERSON and options.person.any() and args.command not in ("investigate",):
        if any((options.person.emails, options.person.usernames, options.person.profiles)):
            console.print("[yellow]note:[/yellow] person hints are only used for person targets")
    quiet = args.quiet or args.json
    err_console = Console(stderr=True, highlight=False, no_color=args.no_color)
    out_console = err_console if args.json else console
    http = _http(args, cfg)
    resolver = _resolver(args, cfg)

    def make_ctx() -> Context:
        return Context(http=http, dns=resolver, config=cfg, options=copy.deepcopy(options), results=ResultSet())

    # autonomy: a company name is resolved to its website, whether it is the seed or a person's --company hint
    from echoint.core.orgs import is_company_name, resolve_company_domain
    from echoint.core.targets import is_domain, normalize_domain

    if ttype is TargetType.PERSON and is_company_name(target):
        found = await resolve_company_domain(make_ctx(), target)
        options.org_name = options.org_name or target
        if found:
            console.print(f"[dim]company seed {escape(target)} -> {found[0]} ({escape(found[1])})[/dim]")
            ttype, target = TargetType.DOMAIN, found[0]
        else:
            # no website names the company: its register entries are still public
            console.print(f"[dim]company seed {escape(target)}: no website names it - checking company registers "
                          f"only (pass its domain for a full scan)[/dim]")
            ttype = TargetType.ORGANIZATION
    elif ttype is TargetType.PERSON and options.person.company and not options.person.domain:
        company = options.person.company
        if is_domain(normalize_domain(company)):
            options.person.domain = normalize_domain(company)
        elif found := await resolve_company_domain(make_ctx(), company):
            options.person.domain = found[0]
            if not quiet:
                console.print(f"[dim]employer {escape(company)} -> {found[0]} ({escape(found[1])})[/dim]")
    if args.command == "investigate" and ttype is TargetType.PERSON:
        options.person.check_usernames = True   # name-derived handles; only corroborated hits are attributed

    if not quiet:
        where = f" · config {cfg.path}" if cfg.path else " · no config file (free sources only)"
        console.print(f"[bold]target[/bold] {escape(target)} [dim]({ttype.value}){escape(where)}[/dim]")
        if ttype is TargetType.PERSON or args.command == "investigate":
            console.print("[dim]person data is personal data: use only with a lawful purpose and keep results "
                          "confidential (add --purpose to document it)[/dim]")
    try:
        with ConsoleObserver(out_console, quiet=quiet) as observer:
            if args.command == "investigate":
                log = (lambda m: err_console.print(f"[dim]{escape(m)}[/dim]")) if not args.quiet else (lambda m: None)
                report = await investigate(target, ttype, make_ctx, depth=args.depth, max_scans=args.max_scans,
                                           observer=observer, log=log)
            else:
                report = await run_scan(target, ttype, make_ctx(), observer)
    except SelectionError as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}  (see `echoint sources`)")
        return 2
    finally:
        await http.aclose()
    if args.json:
        from echoint.report.exporters import to_json

        sys.stdout.write(to_json(report) + "\n")
    else:
        print_report(console, report, max_rows=0 if args.all_rows else 40)
    _emit_outputs(console, report, args.output, target, args.json)
    return 0


def _next_case_file(folder: Path, command: str, target: str) -> Path:
    used = [int(p.name[:2]) for p in folder.glob("[0-9][0-9]-*.json")] if folder.is_dir() else []
    slug = "".join(c if c.isalnum() else "-" for c in target.lower()).strip("-")[:40]
    return folder / f"{(max(used) + 1 if used else 1):02d}-{command}-{slug}.json"


def _case_cmd(args: argparse.Namespace, console: Console) -> int:
    from echoint.casemeta import init_case, load_meta

    if args.case_action == "init":
        path = init_case(args.dir, title=args.title or "", purpose=args.purpose, subject=args.subject,
                         authorisation=args.authorisation, legal_basis=args.legal_basis, lia=args.lia,
                         retention_days=args.retention or None, notice=args.notice, force=args.force)
        console.print(f"case documented: {escape(str(path))}")
        return 0
    meta = load_meta(args.dir)
    if meta is None:
        console.print(f"[red]error:[/red] no meta.json in {escape(args.dir)}")
        return 2
    for k, v in meta.to_dict().items():
        console.print(f"[bold]{k:14}[/bold] {escape(str(v)) if v else '[dim]-[/dim]'}")
    if meta.expired():
        console.print("[yellow]retention expired - `echoint prune` would delete this case[/yellow]")
    return 0


def _prune_cmd(args: argparse.Namespace, console: Console) -> int:
    from echoint.casemeta import expired_cases, prune

    expired = expired_cases(args.cases)
    if not expired:
        console.print("no case past its retention date")
        return 0
    for folder, meta in expired:
        verb = "deleting" if args.yes else "expired"
        console.print(f"{verb}: {escape(str(folder))} (retain until {meta.retain_until})")
    removed = prune(args.cases, apply=args.yes)
    if not args.yes:
        console.print(f"[yellow]{len(removed)} case(s) expired - run again with --yes to delete them[/yellow]")
    return 0


def _diff_cmd(args: argparse.Namespace, console: Console) -> int:
    import json as _json

    from echoint.diff import diff_reports

    d = diff_reports(load_report(args.old), load_report(args.new))

    def row(f):
        return {"kind": f.kind, "value": f.value, "severity": f.severity, "target": f.target}

    if args.format == "json":
        print(_json.dumps({"added": [row(f) for f in d["added"]], "removed": [row(f) for f in d["removed"]],
                           "changed": [{**row(c["finding"]), "severity_was": c["severity"][0],
                                        "confidence": list(c["confidence"])} for c in d["changed"]],
                           "relations_added": [r.to_dict() for r in d["relations_added"]],
                           "relations_removed": [r.to_dict() for r in d["relations_removed"]]}, indent=2))
        return 0
    for label, items in (("+", d["added"]), ("-", d["removed"])):
        for f in items:
            suffix = f"  ({f.target})" if f.target else ""
            print(f"{label} [{f.severity:8}] {f.kind:12} {f.value}{suffix}")
    for c in d["changed"]:
        f = c["finding"]
        print(f"~ {f.kind:12} {f.value}: severity {c['severity'][0]} -> {c['severity'][1]}, "
              f"confidence {c['confidence'][0] or '-'} -> {c['confidence'][1] or '-'}")
    print(f"-- {len(d['added'])} added, {len(d['removed'])} removed, {len(d['changed'])} changed, "
          f"{len(d['relations_added'])} new / {len(d['relations_removed'])} gone relations", file=sys.stderr)
    return 0


def _verify_cmd(args: argparse.Namespace, console: Console) -> int:
    from echoint.verify import verify

    text = Path(args.report).read_text(encoding="utf-8")
    issues = verify(text, load_report(args.case), allow_urls=args.allow_url)
    for i in issues:
        print(i)
    print(f"-- {len(issues)} issue(s)" if issues else "-- report checks out against the case", file=sys.stderr)
    return 1 if issues else 0


def _show(args: argparse.Namespace, console: Console) -> int:
    report = load_report(args.report)
    if args.summary:
        print(summarize(report))
        return 0
    if args.relations:
        print(format_relations(report, args.min_confidence, include_derived=not args.explicit, fmt=args.format))
        return 0
    found = query_report(report, kinds=args.kind, min_severity=args.min_severity, min_confidence=args.min_confidence,
                         grep=args.grep, target=args.for_target, limit=args.limit)
    print(format_findings(report, found, args.format))
    if args.format == "text":
        print(f"-- {len(found)} finding(s)", file=sys.stderr)
    return 0


def _merge(args: argparse.Namespace, console: Console) -> int:
    import glob

    paths: list[str] = []
    for pattern in args.reports:  # Windows shells don't expand wildcards for us
        matches = sorted(glob.glob(pattern)) if any(c in pattern for c in "*?[") else [pattern]
        outputs = {str(_output_path(o, "x").resolve()) for o in args.output}
        paths += [m for m in matches if m not in paths and str(Path(m).resolve()) not in outputs]
    if not paths:
        console.print("[red]error:[/red] no reports matched")
        return 2
    case = merge_reports([load_report(p) for p in paths], title=args.title)
    _emit_outputs(console, case, args.output, case.target, False)
    return 0


def _console_cmd(args: argparse.Namespace, console: Console) -> int:
    import webbrowser

    from echoint.console_server import DIST, discover, serve

    root = Path(args.cases).expanduser().resolve()
    if not root.is_dir():
        console.print(f"[red]error:[/red] cases folder not found: {escape(str(root))}")
        console.print("[dim]Write scans into it, e.g. `echoint person \"Jane Doe\" -o cases/jane-doe/01.json`.[/dim]")
        return 2
    if not (DIST / "index.html").is_file():
        console.print("[red]error:[/red] the console UI is not built - run `npm install && npm run export` in console/")
        return 2
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        console.print("[yellow]warning:[/yellow] serving cases beyond localhost exposes personal data to your network")
    try:
        server = serve(root, args.host, args.port)
    except OSError as exc:
        console.print(f"[red]error:[/red] cannot listen on {args.host}:{args.port} ({escape(str(exc))})")
        return 2
    url = f"http://{'localhost' if args.host in ('127.0.0.1', '::1') else args.host}:{server.server_address[1]}/"
    console.print(f"[bold]ECHOINT console[/bold] {url}  [dim]· {len(discover(root))} case(s) in {escape(str(root))}"
                  " · Ctrl+C to stop[/dim]")
    if not args.no_open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _install_skill(args: argparse.Namespace, console: Console) -> int:
    from importlib.resources import files

    text = files("echoint").joinpath("skill/SKILL.md").read_text(encoding="utf-8")
    if args.print_only:
        print(text)
        return 0
    base = Path(args.dir).expanduser() if args.dir else Path.home() / ".claude" / "skills"
    dest = base / "echoint" / "SKILL.md"
    if dest.exists() and not args.force:
        console.print(f"[yellow]{escape(str(dest))} exists (use --force to overwrite)[/yellow]")
        return 1
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")
    console.print(f"[green]skill installed:[/green] {escape(str(dest))}")
    console.print("[dim]Restart your agent; then ask e.g. \"investigate the footprint of <name> (purpose: ...)\".[/dim]")
    return 0


async def _password(args: argparse.Namespace, console: Console) -> int:
    if args.stdin:
        # PowerShell pipes prepend a UTF-8 BOM, which would silently change the hash.
        password = sys.stdin.readline().lstrip("﻿").rstrip("\r\n")
    else:
        password = getpass.getpass("Password to check (input hidden): ")
    if not password:
        console.print("[red]no password given[/red]")
        return 2
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    del password
    prefix, suffix = digest[:5], digest[5:]
    cfg = load_config(args.config)
    http = _http(args, cfg)
    try:
        text = await http.get_text(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"Add-Padding": "true"})
    except SourceError as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}")
        return 1
    finally:
        await http.aclose()
    count = 0
    for line in (text or "").splitlines():
        h, _, n = line.partition(":")
        if h.strip() == suffix:
            count = int(n.strip() or 0)
            break
    console.print("[dim]Only the first 5 characters of the SHA-1 hash were sent (k-anonymity).[/dim]")
    if count:
        console.print(f"[bold red]PWNED[/bold red] - this password appears [bold]{count:,}[/bold] times in breach "
                      "corpora. Do not use it anywhere.")
        return 3
    console.print("[bold green]Not found[/bold green] in Pwned Passwords. (That alone does not make it strong.)")
    return 0


def _sources(args: argparse.Namespace, console: Console) -> int:
    cfg = load_config(args.config)
    ttypes = [TargetType(args.type)] if args.type else None
    t = Table(title="ECHOINT modules", title_justify="left", expand=True)
    for col, kw in (("Module", {"no_wrap": True}), ("Targets", {}), ("Stage", {}), ("Key", {}),
                    ("Mode", {}), ("Description", {"ratio": 3})):
        t.add_column(col, **kw)
    for cls in describe_modules(ttypes):
        if cls.requires_key:
            key = f"[green]{cls.requires_key} ✓[/green]" if cfg.has(cls.requires_key) else f"[red]{cls.requires_key} ✗[/red]"
        elif cls.optional_key:
            key = f"[dim]{cls.optional_key} (optional{' ✓' if cfg.has(cls.optional_key) else ''})[/dim]"
        else:
            key = "[dim]free[/dim]"
        mode = "active" if cls.active else "passive"
        if not cls.default:
            mode += ", opt-in"
        t.add_row(cls.name, ", ".join(x.value for x in cls.targets), str(cls.stage), key, mode, cls.description)
    console.print(t)
    console.print("[dim]stage 1 = collectors (select with -s), 2-3 = enrichment (flags: --no-resolve, "
                  "--no-enrich, --pivot). Active modules are skipped with --passive.[/dim]")
    return 0


async def _sites(args: argparse.Namespace, console: Console) -> int:
    from echoint.modules.sites import SITES
    from echoint.modules.username import FOUND, MISSING, check_site

    if not args.verify:
        t = Table(title=f"{len(SITES)} username sites", title_justify="left")
        t.add_column("Site")
        t.add_column("Category")
        t.add_column("Profile URL")
        t.add_column("Detection")
        for s in SITES:
            t.add_row(s.name, s.category, s.url, s.check)
        console.print(t)
        return 0
    cfg = load_config(args.config)
    http = _http(args, cfg)
    ctx = Context(http=http, dns=_resolver(args, cfg), config=cfg, options=ScanOptions(), results=ResultSet())
    random_name = "echoint" + secrets.token_hex(5)
    sem = asyncio.Semaphore(10)

    async def verify(site):
        async with sem:
            known = await check_site(site, site.known, ctx) if site.known else ("-", {}, "no known username")
            rand = await check_site(site, random_name, ctx)
            return site, known, rand

    with console.status("verifying site detectors…"):
        rows = await asyncio.gather(*(verify(s) for s in SITES))
    await http.aclose()
    t = Table(title="Site detector verification", title_justify="left")
    for col in ("Site", "Known user", "Random user", "Verdict"):
        t.add_column(col)
    broken = 0
    for site, known, rand in rows:
        good = known[0] == FOUND and rand[0] == MISSING
        broken += not good
        verdict = "[green]ok[/green]" if good else "[red]broken[/red]"
        t.add_row(site.name, f"{known[0]} {escape(known[2])}", f"{rand[0]} {escape(rand[2])}", verdict)
    console.print(t)
    console.print(f"{len(rows) - broken}/{len(rows)} detectors working")
    return 0 if not broken else 1


def _config(args: argparse.Namespace, console: Console) -> int:
    if args.init:
        path = Path(args.path) if args.path else default_config_path()
        try:
            write_template(path, overwrite=args.force)
        except FileExistsError as exc:
            console.print(f"[yellow]{escape(str(exc))}[/yellow]")
            return 1
        console.print(f"[green]config template written:[/green] {escape(str(path))}")
        return 0
    cfg = load_config(args.config)
    console.print(f"config file: {escape(str(cfg.path)) if cfg.path else '[dim]none found[/dim]'}")
    console.print(f"default location: {escape(str(default_config_path()))}  (create with `echoint config --init`)")
    t = Table(title="API keys", title_justify="left")
    t.add_column("Key")
    t.add_column("Status")
    t.add_column("Where to get it")
    for name, (desc, envs) in API_KEYS.items():
        value = cfg.key(name)
        status = f"[green]set[/green] ({value[:3]}…{value[-2:]})" if value and len(value) > 8 else (
            "[green]set[/green]" if value else "[dim]not set[/dim]")
        t.add_row(name, status, f"{desc}  [dim]env: ECHOINT_{name.upper()}_KEY{''.join(', ' + e for e in envs)}[/dim]")
    console.print(t)
    return 0


def _fix_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _fix_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    console = _console(args)
    if args.command in SCAN_COMMANDS and not (args.no_banner or args.quiet or args.json):
        banner(console)
    try:
        if args.command in SCAN_COMMANDS:
            return asyncio.run(_scan(args, console))
        if args.command == "show":
            return _show(args, console)
        if args.command == "merge":
            return _merge(args, console)
        if args.command == "install-skill":
            return _install_skill(args, console)
        if args.command == "console":
            return _console_cmd(args, console)
        if args.command == "case":
            return _case_cmd(args, console)
        if args.command == "prune":
            return _prune_cmd(args, console)
        if args.command == "diff":
            return _diff_cmd(args, console)
        if args.command == "verify-report":
            return _verify_cmd(args, console)
        if args.command == "password":
            return asyncio.run(_password(args, console))
        if args.command == "sources":
            return _sources(args, console)
        if args.command == "sites":
            return asyncio.run(_sites(args, console))
        if args.command == "config":
            return _config(args, console)
    except KeyboardInterrupt:
        console.print("\n[yellow]interrupted[/yellow]")
        return 130
    except FileNotFoundError as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}")
        return 2
    except (ValueError, KeyError) as exc:
        if args.command in ("show", "merge", "diff", "verify-report"):  # malformed or non-ECHOINT JSON
            console.print(f"[red]error:[/red] not a valid ECHOINT JSON report ({escape(str(exc))})")
            return 2
        raise
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
