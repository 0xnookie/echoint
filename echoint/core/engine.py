"""Scan orchestration: selects modules, runs them stage by stage, collects findings."""

from __future__ import annotations

import asyncio
import time
from typing import Iterable, Protocol

from echoint import __version__
from echoint.core.http import AuthError, SourceError
from echoint.core.models import ModuleRun, Relation, ScanReport, TargetType
from echoint.modules import REGISTRY, Module
from echoint.modules.base import Context


class Observer(Protocol):
    def module_started(self, name: str, stage: int) -> None: ...
    def module_finished(self, run: ModuleRun) -> None: ...
    def stage_started(self, stage: int, names: list[str]) -> None: ...


class NullObserver:
    def module_started(self, name: str, stage: int) -> None:
        pass

    def module_finished(self, run: ModuleRun) -> None:
        pass

    def stage_started(self, stage: int, names: list[str]) -> None:
        pass


class SelectionError(ValueError):
    pass


def modules_for(ttype: TargetType) -> list[type[Module]]:
    return [cls for cls in REGISTRY.values() if ttype in cls.targets]


def select_modules(ttype: TargetType, ctx: Context) -> tuple[list[Module], list[ModuleRun]]:
    """Pick module instances for a target type. Returns (to_run, skipped_runs)."""
    opts = ctx.options
    candidates = modules_for(ttype)
    names = {c.name for c in candidates}
    if opts.sources:
        unknown = [s for s in opts.sources if s not in REGISTRY]
        if unknown:
            raise SelectionError(f"unknown module(s): {', '.join(unknown)}")
        wrong = [s for s in opts.sources if s not in names]
        if wrong:
            raise SelectionError(
                f"module(s) not applicable to {ttype.value} targets: {', '.join(wrong)}"
            )
    unknown_ex = [s for s in opts.exclude if s not in REGISTRY]
    if unknown_ex:
        raise SelectionError(f"unknown module(s) in --exclude: {', '.join(unknown_ex)}")

    run: list[Module] = []
    skipped: list[ModuleRun] = []
    for cls in candidates:
        mod = cls()
        explicit = bool(opts.sources) and cls.name in opts.sources
        if cls.name in opts.exclude:
            continue
        if not explicit:
            # An explicit --sources list restricts the collectors (stage 1); enrichment stages
            # keep following their flags (--no-resolve, --no-enrich, --pivot). For a company target
            # every module is a collector (the registers run in stage 2 only to follow org-profile).
            if opts.sources and (cls.stage == 1 or ttype is TargetType.ORGANIZATION):
                continue
            if not mod.enabled_by_options(opts):
                continue
        ok, why = mod.available(ctx)
        if not ok:
            skipped.append(ModuleRun(name=cls.name, status="skipped", error=why, stage=cls.stage))
            continue
        run.append(mod)
    return run, skipped


async def _run_module(mod: Module, target: str, ctx: Context, observer: Observer) -> ModuleRun:
    run = ModuleRun(name=mod.name, stage=mod.stage)
    for host, interval in mod.rate_limits.items():
        ctx.http.set_rate(host, interval)
    timeout = mod.timeout or ctx.options.module_timeout
    observer.module_started(mod.name, mod.stage)
    start = time.monotonic()

    async def consume() -> None:
        async for item in mod.run(target, ctx):
            if isinstance(item, Relation):
                ctx.results.add_relation(item)
                continue
            run.findings += 1
            if ctx.results.add(item):
                run.new += 1

    try:
        await asyncio.wait_for(consume(), timeout=timeout)
        run.status = "ok"
    except asyncio.TimeoutError:
        run.status = "timeout"
        run.error = f"timed out after {timeout:.0f}s (partial results kept)"
    except AuthError as exc:
        run.status = "error"
        run.error = f"{exc} - check the API key / plan"
    except SourceError as exc:
        run.status = "error"
        run.error = str(exc)
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # a broken module must never kill the scan
        run.status = "error"
        run.error = f"{type(exc).__name__}: {exc}"
    run.duration = time.monotonic() - start
    run.notes = list(mod.notes)
    observer.module_finished(run)
    return run


async def run_scan(
    target: str,
    ttype: TargetType,
    ctx: Context,
    observer: Observer | None = None,
) -> ScanReport:
    observer = observer or NullObserver()
    ctx.main_target = target
    ctx.target_type = ttype
    report = ScanReport(target=target, target_type=ttype, results=ctx.results,
                        options=ctx.options.to_dict(), tool_version=__version__)
    modules, skipped = select_modules(ttype, ctx)
    report.runs.extend(skipped)
    for run in skipped:
        observer.module_finished(run)

    stages = sorted({m.stage for m in modules})
    for stage in stages:
        batch = [m for m in modules if m.stage == stage]
        observer.stage_started(stage, [m.name for m in batch])
        runs = await asyncio.gather(*(_run_module(m, target, ctx, observer) for m in batch))
        report.runs.extend(runs)
    report.finished = time.time()
    return report


def describe_modules(ttypes: Iterable[TargetType] | None = None) -> list[type[Module]]:
    wanted = set(ttypes) if ttypes else None
    mods = [c for c in REGISTRY.values() if wanted is None or wanted & set(c.targets)]
    return sorted(mods, key=lambda c: (c.stage, c.category, c.name))
