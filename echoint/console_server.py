"""`echoint console`: serve the multi-case web console and its data.

Like a static site plus two JSON endpoints, rebuilt from disk on every request (new scans show up live):

    /data/cases.json          manifest of every case found under the cases directory
    /data/case/<id>.json      one case's view model (the same model the single-file case.html embeds)

A case is a folder containing ``case.json`` (from ``echoint merge``) or any ECHOINT JSON reports (merged on
the fly), or a single report file directly in the cases directory. Binds to 127.0.0.1 by default: cases hold
personal data.
"""

from __future__ import annotations

import json
import mimetypes
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from echoint.casemeta import META, load_meta
from echoint.core.graph import build_graph
from echoint.core.models import ScanReport

DIST = Path(str(files("echoint").joinpath("console_dist")))
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80] or "case"


def is_report(data: Any) -> bool:
    return isinstance(data, dict) and data.get("tool") == "ECHOINT" and "findings" in data and "target" in data


def _time(value: Any) -> float:
    """Epoch seconds of a report's ISO 'started' timestamp, 0 when missing."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _load(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if is_report(data) else None


@dataclass
class CaseSource:
    id: str
    path: Path            # folder or single file
    files: list[Path]     # report files making up the case
    scans: list[Path] = field(default_factory=list)   # individual scan reports (for "what changed")

    @property
    def mtime(self) -> float:
        extra = [self.path / META] if self.path.is_dir() else []
        return max((f.stat().st_mtime for f in [*self.files, *self.scans, *extra] if f.exists()), default=0.0)


def discover(root: Path) -> list[CaseSource]:
    """Find cases: folders with case.json / ECHOINT reports, plus loose report files."""
    out: list[CaseSource] = []
    seen: set[str] = set()
    if not root.is_dir():
        return out

    def add(cid: str, path: Path, reports: list[Path], scans: list[Path] | None = None) -> None:
        base, n = cid, 2
        while cid in seen:
            cid, n = f"{base}-{n}", n + 1
        seen.add(cid)
        out.append(CaseSource(cid, path, reports, scans or []))

    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_dir() and not entry.name.startswith("."):
            case_file = entry / "case.json"
            loaded = {p: _load(p) for p in sorted(entry.glob("*.json")) if p.name not in ("case.json", META)}
            scans = [p for p, data in loaded.items() if data]
            case = _load(case_file) if case_file.is_file() else None
            if case:
                # scans run after case.json was merged aren't in it yet: show them on top of it
                end = _time(case.get("started")) + float(case.get("duration_seconds") or 0)
                newer = [p for p in scans if end and _time(loaded[p].get("started")) > end + 60]
                add(slug(entry.name), entry, [case_file, *newer], scans)
                continue
            if scans:
                add(slug(entry.name), entry, scans, scans)
        elif entry.is_file() and entry.suffix == ".json" and _load(entry):
            add(slug(entry.stem), entry, [entry])
    return out


def changes(src: CaseSource) -> dict | None:
    """What the newest scan of the case's main target added, removed or changed versus the previous one."""
    from echoint.diff import diff_reports
    from echoint.report.common import detail, label

    scans = []
    for f in src.scans:
        try:
            scans.append(ScanReport.from_dict(json.loads(f.read_text(encoding="utf-8"))))
        except (OSError, ValueError, KeyError):
            continue
    if len(scans) < 2:
        return None
    main = (scans[0].target, scans[0].target_type)
    same = sorted((r for r in scans if (r.target, r.target_type) == main), key=lambda r: r.started)
    if len(same) < 2:
        return None
    d = diff_reports(same[-2], same[-1])

    def row(f) -> dict:
        return {"k": f.kind, "v": label(f)[:300], "d": detail(f)[:300], "s": f.severity, "t": f.target or ""}

    stamp = lambda t: time.strftime("%Y-%m-%d %H:%M", time.gmtime(t))  # noqa: E731
    return {"from": stamp(d["from"]), "to": stamp(d["to"]), "added": [row(f) for f in d["added"][:500]],
            "removed": [row(f) for f in d["removed"][:500]],
            "changed": [{**row(c["finding"]), "was": c["severity"][0], "conf": list(c["confidence"])}
                        for c in d["changed"][:300]]}


class CaseStore:
    """Builds manifests and view models, cached by file modification time."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, ScanReport, dict, dict]] = {}

    def _report(self, src: CaseSource) -> tuple[ScanReport, dict, dict]:
        from echoint.case import merge_reports
        from echoint.report.html import build_view

        mtime = src.mtime
        with self._lock:
            hit = self._cache.get(src.id)
            if hit and hit[0] == mtime:
                return hit[1], hit[2], hit[3]
        reports = [ScanReport.from_dict(json.loads(f.read_text(encoding="utf-8"))) for f in src.files]
        report = reports[0] if len(reports) == 1 else merge_reports(reports)
        view = build_view(report)
        meta = load_meta(src.path) if src.path.is_dir() else None
        view["meta"] = meta.to_dict() | {"expired": meta.expired()} if meta else None
        view["changes"] = changes(src)
        entry = self._entry(src, report, view)
        with self._lock:
            self._cache[src.id] = (mtime, report, view, entry)
        return report, view, entry

    @staticmethod
    def _entry(src: CaseSource, report: ScanReport, view: dict) -> dict:
        sev = report.results.severity_counts()
        face = next((a["img"] for a in view["identity"]["avatars"] if a["conf"] in ("high", "confirmed")), "")
        if len(face) > 80_000:
            face = ""
        graph = build_graph(report)
        partial = any(r.status in ("error", "timeout") for r in report.runs)
        return {
            "id": src.id, "title": report.target, "type": report.target_type.value,
            "purpose": str(report.options.get("purpose") or ""), "updated": src.mtime,
            "findings": len(report.results), "severity": sev, "score": view["score"],
            "entities": len(graph["nodes"]), "relations": len(graph["edges"]),
            "modules": len(report.runs), "partial": partial, "face": face,
            "scans": len(src.scans) or len(src.files),
            "subject": (view.get("meta") or {}).get("subject", ""),
            "retain_until": (view.get("meta") or {}).get("retain_until", ""),
            "expired": bool((view.get("meta") or {}).get("expired")),
            "changes": len((view.get("changes") or {}).get("added", [])) if view.get("changes") else None,
        }

    def manifest(self) -> dict:
        cases = []
        for src in discover(self.root):
            try:
                cases.append(self._report(src)[2])
            except Exception as exc:  # a broken file must not hide the other cases
                cases.append({"id": src.id, "title": src.path.name, "type": "unknown", "error": str(exc)[:200],
                              "updated": src.mtime})
        cases.sort(key=lambda c: -float(c.get("updated") or 0))
        return {"tool": "ECHOINT", "root": str(self.root), "cases": cases}

    def view(self, case_id: str) -> dict | None:
        if not _ID_RE.match(case_id):
            return None
        for src in discover(self.root):
            if src.id == case_id:
                return self._report(src)[1]
        return None


def make_handler(store: CaseStore, dist: Path):
    dist = dist.resolve()

    class Handler(SimpleHTTPRequestHandler):
        server_version = "echoint-console"

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet by default
            pass

        def _json(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_GET(self) -> None:  # noqa: N802
            path = unquote(urlsplit(self.path).path)
            if path == "/data/cases.json":
                return self._json(store.manifest())
            m = re.match(r"^/data/case/([^/]+)\.json$", path)
            if m:
                view = store.view(m.group(1))
                return self._json(view) if view is not None else self._json({"error": "unknown case"}, 404)
            return self._static(path)

        def _static(self, path: str) -> None:
            target = (dist / path.lstrip("/")).resolve()
            if dist not in target.parents and target != dist:
                return self._json({"error": "forbidden"}, 403)
            if target.is_dir():
                target = target / "index.html"
            elif not target.exists() and (target.parent / (target.name + ".html")).exists():
                target = target.parent / (target.name + ".html")
            if not target.is_file():
                target = dist / "404.html"
                status = HTTPStatus.NOT_FOUND
                if not target.is_file():
                    return self._json({"error": "console not built - run `npm run export` in console/"}, 404)
            else:
                status = HTTPStatus.OK
            data = target.read_bytes()
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            self.send_response(status)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") else ""))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

    return Handler


def serve(root: Path, host: str = "127.0.0.1", port: int = 8765, dist: Path | None = None) -> ThreadingHTTPServer:
    store = CaseStore(root)
    return ThreadingHTTPServer((host, port), make_handler(store, dist or DIST))
