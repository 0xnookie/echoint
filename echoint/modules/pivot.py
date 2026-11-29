"""Run other modules against secondary targets (emails, usernames) discovered during a scan."""

from __future__ import annotations

import asyncio
from typing import AsyncIterator, Iterable

from echoint.core.models import Finding, Relation, TargetType
from echoint.modules.base import REGISTRY, Context, Module

# Modules used when pivoting on each identifier type (only those whose key requirements are met run).
PIVOT_MODULES: dict[TargetType, list[str]] = {
    TargetType.EMAIL: ["hibp", "xposedornot", "hudsonrock", "gravatar", "github-email", "pgp-email", "leakcheck"],
    TargetType.USERNAME: ["accounts", "github-user", "keybase", "wayback-profiles"],
}


async def run_pivots(
    ctx: Context,
    targets: Iterable[tuple[TargetType, str]],
    module_names: dict[TargetType, list[str]] | None = None,
    failures: dict[str, int] | None = None,
) -> AsyncIterator[Finding | Relation]:
    """Yield findings/relations for every (type, value) pivot. Findings get ``target=value``.

    Each module processes its pivot targets sequentially (respecting its rate limits); different
    modules run concurrently. One failing lookup never stops the others.
    """
    module_names = module_names or PIVOT_MODULES
    failures = failures if failures is not None else {}
    by_type: dict[TargetType, list[str]] = {}
    for ttype, value in targets:
        lst = by_type.setdefault(ttype, [])
        if value not in lst:
            lst.append(value)

    jobs: list[tuple[Module, list[str]]] = []
    for ttype, values in by_type.items():
        for name in module_names.get(ttype, []):
            cls = REGISTRY.get(name)
            if cls is None:
                continue
            mod = cls()
            ok, _ = mod.available(ctx)
            if not ok:
                continue
            for host, iv in mod.rate_limits.items():
                ctx.http.set_rate(host, iv)
            jobs.append((mod, values))
    if not jobs:
        return

    queue: asyncio.Queue[Finding | Relation | None] = asyncio.Queue()

    async def worker(mod: Module, values: list[str]) -> None:
        try:
            for value in values:
                try:
                    timeout = mod.timeout or ctx.options.module_timeout
                    await asyncio.wait_for(_drain(mod, value, ctx, queue), timeout=timeout)
                except Exception:  # noqa: BLE001 - recorded, never fatal
                    failures[mod.name] = failures.get(mod.name, 0) + 1
        finally:
            await queue.put(None)

    tasks = [asyncio.create_task(worker(m, v)) for m, v in jobs]
    remaining = len(tasks)
    try:
        while remaining:
            item = await queue.get()
            if item is None:
                remaining -= 1
                continue
            yield item
    finally:
        for t in tasks:
            t.cancel()


async def _drain(mod: Module, value: str, ctx: Context, queue: asyncio.Queue) -> None:
    async for item in mod.run(value, ctx):
        if isinstance(item, Finding):
            item.target = item.target or value
            item.sources = [f"{mod.name} (pivot)"]
        await queue.put(item)
