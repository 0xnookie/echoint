import json
import threading
import urllib.error
import urllib.request

import pytest

from echoint.console_server import CaseStore, discover, serve
from echoint.core.models import Finding, ScanReport, TargetType
from echoint.report.exporters import to_json


def report(target: str, ttype: TargetType = TargetType.PERSON, n: int = 2) -> str:
    r = ScanReport(target=target, target_type=ttype, tool_version="t", options={"purpose": "test"})
    for i in range(n):
        r.results.add(Finding("account", f"https://example.com/{target}/{i}", "t", {"site": "X", "confidence": "high"}))
    r.finished = r.started + 1
    return to_json(r)


@pytest.fixture
def cases(tmp_path):
    (tmp_path / "jane-doe").mkdir()
    (tmp_path / "jane-doe" / "case.json").write_text(report("Jane Doe"), encoding="utf-8")
    (tmp_path / "multi").mkdir()
    (tmp_path / "multi" / "01.json").write_text(report("Max Muster"), encoding="utf-8")
    (tmp_path / "multi" / "02.json").write_text(report("max@acme.example", TargetType.EMAIL), encoding="utf-8")
    (tmp_path / "multi" / "notes.json").write_text('{"not": "a report"}', encoding="utf-8")
    (tmp_path / "loose-report.json").write_text(report("acme.example", TargetType.DOMAIN), encoding="utf-8")
    (tmp_path / "empty").mkdir()
    return tmp_path


def test_discover_cases(cases):
    found = {c.id: c for c in discover(cases)}
    assert set(found) == {"jane-doe", "multi", "loose-report"}
    assert [p.name for p in found["multi"].files] == ["01.json", "02.json"]   # non-reports ignored


def test_manifest_and_views(cases):
    store = CaseStore(cases)
    m = store.manifest()
    entries = {c["id"]: c for c in m["cases"]}
    assert entries["jane-doe"]["type"] == "person" and entries["jane-doe"]["findings"] == 2
    assert entries["multi"]["scans"] == 2 and entries["multi"]["title"] == "Max Muster"
    view = store.view("multi")
    assert view["target"] == "Max Muster" and any(f["t"] == "max@acme.example" for f in view["findings"])
    assert store.view("../etc") is None and store.view("nope") is None


def test_http_server_serves_ui_and_data(cases, tmp_path_factory):
    dist = tmp_path_factory.mktemp("dist")
    (dist / "index.html").write_text("<html>console</html>", encoding="utf-8")
    (dist / "cases").mkdir()
    (dist / "cases" / "index.html").write_text("<html>cases</html>", encoding="utf-8")
    (dist / "404.html").write_text("<html>404</html>", encoding="utf-8")
    server = serve(cases, "127.0.0.1", 0, dist=dist)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        get = lambda p: urllib.request.urlopen(base + p, timeout=10)  # noqa: E731
        assert json.load(get("/data/cases.json"))["cases"]
        assert json.load(get("/data/case/jane-doe.json"))["target"] == "Jane Doe"
        assert b"cases" in get("/cases/").read()
        for path in ("/data/case/unknown.json", "/missing/", "/..%2F..%2Fpyproject.toml"):
            with pytest.raises(urllib.error.HTTPError) as err:
                get(path)
            assert err.value.code in (403, 404)
    finally:
        server.shutdown()
        server.server_close()
