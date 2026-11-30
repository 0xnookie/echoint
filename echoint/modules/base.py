"""Module base class, registry and scan context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, AsyncIterator, Callable, ClassVar

from echoint.core.models import Finding, Relation, ResultSet, TargetType, node_id

if TYPE_CHECKING:
    from echoint.config import Config
    from echoint.core.dnsresolver import Resolver
    from echoint.core.http import HttpClient


@dataclass
class ScanOptions:
    sources: list[str] | None = None      # explicit module selection
    exclude: list[str] = field(default_factory=list)
    passive: bool = False                 # never contact the target's own infrastructure
    resolve: bool = True                  # resolve discovered hosts
    enrich: bool = True                   # enrich IPs (ports, CVEs, ASN)
    pivot: bool = False                   # breach-check harvested emails
    limit: int = 500                      # max items per source for bulky results
    wayback_limit: int = 10000            # max archived URLs to pull from the Wayback CDX
    max_resolve: int = 2000
    max_enrich_ips: int = 150
    max_pivot: int = 25
    crawl_pages: int = 25
    module_timeout: float = 180.0
    scrape_search: bool = False           # allow scraping Bing/DuckDuckGo when no search API key is set
    avatars: bool = True                  # embed profile pictures in reports (person/username/email scans)
    org_name: str = ""                    # organisation name for employee discovery (domain scans)
    country: str = ""                     # ISO country code of the company, for register lookups ("de", "fr")
    subject: str = "unknown"              # self | organisation | public | private | unknown (guards sensitive steps)
    person: PersonHints = field(default_factory=lambda: PersonHints())
    purpose: str = ""                     # documented reason for the investigation (shown in reports)

    def to_dict(self) -> dict:
        out = {k: v for k, v in self.__dict__.items() if k != "person"}
        out["person"] = self.person.__dict__ if self.person.any() else {}
        return out


@dataclass
class PersonHints:
    """Known facts about a person target; they seed lookups and score candidate matches."""

    emails: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    profiles: list[str] = field(default_factory=list)   # profile URLs already known (e.g. found via web search)
    pages: list[str] = field(default_factory=list)      # public pages mentioning the person (team page, listing)
    company: str = ""
    domain: str = ""                                    # employer's email domain, for address patterns
    location: str = ""
    check_usernames: bool = False                       # also pivot on name-derived username guesses

    def any(self) -> bool:
        return any(v for v in self.__dict__.values())


@dataclass
class Context:
    http: "HttpClient"
    dns: "Resolver"
    config: "Config"
    options: ScanOptions
    results: ResultSet
    log: Callable[[str], None] = lambda msg: None
    main_target: str = ""
    target_type: TargetType | None = None
    cache: dict = field(default_factory=dict)


class Module:
    """A data source. Subclasses implement :meth:`run` as an async generator of findings."""

    name: ClassVar[str] = ""
    description: ClassVar[str] = ""
    targets: ClassVar[tuple[TargetType, ...]] = ()
    category: ClassVar[str] = "misc"
    requires_key: ClassVar[str | None] = None   # config key that must be present
    optional_key: ClassVar[str | None] = None   # config key that improves results
    default: ClassVar[bool] = True              # run when no explicit selection is made
    active: ClassVar[bool] = False              # touches target infrastructure directly
    stage: ClassVar[int] = 1                    # >1 runs after earlier stages (enrichment)
    timeout: ClassVar[float | None] = None      # per-module override of options.module_timeout
    rate_limits: ClassVar[dict[str, float]] = {}  # host -> min seconds between requests

    def __init__(self) -> None:
        self.notes: list[str] = []

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def key(self, ctx: Context) -> str | None:
        name = self.requires_key or self.optional_key
        return ctx.config.key(name) if name else None

    def available(self, ctx: Context) -> tuple[bool, str]:
        if self.requires_key and not ctx.config.has(self.requires_key):
            return False, f"needs API key '{self.requires_key}'"
        if self.active and ctx.options.passive:
            return False, "active module disabled by --passive"
        return True, ""

    def enabled_by_options(self, options: ScanOptions) -> bool:
        """Whether the module runs when not explicitly selected. Override for flag-driven modules."""
        return self.default

    def F(self, kind: str, value: str, data: dict | None = None, severity: str = "info",
          target: str | None = None) -> Finding:
        return Finding(kind=kind, value=value, source=self.name, data=data or {}, severity=severity,
                       target=target)

    def R(self, src: tuple[str, str], rel: str, dst: tuple[str, str], confidence: str = "medium",
          evidence: str | list[str] = "", **data) -> Relation:
        """Relation between two entities given as (kind, value) pairs."""
        return Relation(src=node_id(*src), rel=rel, dst=node_id(*dst), source=self.name, confidence=confidence,
                        evidence=evidence if isinstance(evidence, list) else ([evidence] if evidence else []),
                        data=data)

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding]:  # pragma: no cover
        raise NotImplementedError
        yield  # noqa: unreachable - marks this as an async generator


REGISTRY: dict[str, type[Module]] = {}


def register(cls: type[Module]) -> type[Module]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} has no name")
    if cls.name in REGISTRY:
        raise ValueError(f"duplicate module name {cls.name!r}")
    REGISTRY[cls.name] = cls
    return cls
