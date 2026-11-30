"""Shared fixtures: an offline Context with a mocked HTTP transport and a fake DNS resolver."""

from __future__ import annotations

import asyncio
from typing import Callable

import httpx
import pytest

from echoint.config import Config
from echoint.core.http import HttpClient
from echoint.core.models import Finding, ResultSet, TargetType
from echoint.modules.base import Context, ScanOptions


class FakeResolver:
    """Answers from a dict {(name, rtype): [values]}; everything else is empty/NXDOMAIN."""

    def __init__(self, answers: dict | None = None, nxdomain: set[str] | None = None) -> None:
        self.answers = answers or {}
        self.nxdomain = nxdomain or set()

    async def query(self, name: str, rtype: str) -> list[str]:
        return list(self.answers.get((name, rtype), []))

    async def exists(self, name: str):
        if name in self.nxdomain:
            return False
        return True

    async def resolve_host(self, name: str) -> dict:
        return {"a": await self.query(name, "A"), "aaaa": await self.query(name, "AAAA"),
                "cname": await self.query(name, "CNAME")}

    async def ptr(self, ip: str) -> list[str]:
        return await self.query(ip, "PTR")

    async def wildcard_ips(self, domain: str) -> set[str]:
        return set(self.answers.get(("*." + domain, "A"), []))

    async def asn_lookup(self, ip: str):
        return self.answers.get(("asn", ip))

    async def asn_name(self, asn: str) -> str:
        return "TEST-AS"

    async def axfr(self, ns: str, domain: str, timeout: float = 8.0):
        return None


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    """Request budgets (Handelsregister) go to a per-test folder, never the user's real state directory."""
    monkeypatch.setenv("ECHOINT_STATE_DIR", str(tmp_path / "state"))


@pytest.fixture
def make_ctx():
    def factory(handler: Callable[[httpx.Request], httpx.Response] | None = None, *, dns=None, keys=None,
                options: ScanOptions | None = None, target_type=TargetType.DOMAIN, main_target="example.com"):
        handler = handler or (lambda req: httpx.Response(404))
        http = HttpClient(transport=httpx.MockTransport(handler), max_retries=0)
        return Context(http=http, dns=dns or FakeResolver(), config=Config(keys=keys or {}),
                       options=options or ScanOptions(), results=ResultSet(),
                       main_target=main_target, target_type=target_type)

    return factory


def collect(module, target: str, ctx: Context) -> list[Finding]:
    async def go():
        out = []
        async for f in module.run(target, ctx):
            out.append(f)
        return out

    return asyncio.run(go())


def by_kind(findings: list[Finding], kind: str) -> list[Finding]:
    return [f for f in findings if isinstance(f, Finding) and f.kind == kind]
