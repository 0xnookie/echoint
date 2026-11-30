"""Core data model: targets, findings and the scan report."""

from __future__ import annotations

import calendar
import enum
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator


class TargetType(str, enum.Enum):
    DOMAIN = "domain"
    EMAIL = "email"
    USERNAME = "username"
    IP = "ip"
    PERSON = "person"
    ORGANIZATION = "organization"   # a company by its legal name: register lookups, no website needed


CONFIDENCES = ("low", "medium", "high", "confirmed")
CONFIDENCE_RANK = {c: i for i, c in enumerate(CONFIDENCES)}


class Kind(str, enum.Enum):
    """Finding categories. Order here is the order used in reports."""

    ISSUE = "issue"            # security posture problems (missing DMARC, takeover, exposed files)
    STEALER = "stealer"        # infostealer malware infections
    BREACH = "breach"          # data breaches
    PASTE = "paste"            # paste site exposure
    ACCOUNT = "account"        # online accounts / profiles
    PROFILE = "profile"        # rich profile records (gravatar, github, keybase)
    PERSON = "person"          # names of people
    ORGANIZATION = "organization"  # employers, schools, institutions
    LOCATION = "location"
    EMAIL = "email"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    NETWORK = "network"        # ASN / netblock / hosting
    PORT = "port"
    VULN = "vuln"
    HOSTNAME = "hostname"      # hostnames related to an IP (PTR, co-hosted)
    URL = "url"                # interesting URLs (archives, crawl, robots)
    CODE = "code"              # source code references (GitHub)
    KEY = "key"                # PGP keys
    DNS = "dns"
    REGISTRATION = "registration"
    TECH = "tech"              # technologies and third-party services
    SOCIAL = "social"          # social media links found on websites
    ARCHIVE = "archive"        # web archive history
    INFO = "info"


KIND_ORDER = {k.value: i for i, k in enumerate(Kind)}

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Kinds whose values are case-insensitive identifiers.
_CASEFOLD_KINDS = {Kind.SUBDOMAIN.value, Kind.EMAIL.value, Kind.IP.value, Kind.HOSTNAME.value}


_TLD_SUFFIX = re.compile(r"\.(?:com|net|org|io|co|ru|de|fr|cn|jp|uk|co\.uk|com\.br|in|info|biz|me|tv|cd|gg|us|eu|pl|it|es|nl|br|kr|vn|id|tr|ir|ua)$")


def breach_key(name: str) -> str:
    """Normalise breach names across sources: 'Adobe.com', 'adobe', 'Adobe ' -> 'adobe'."""
    n = name.strip().lower()
    n = _TLD_SUFFIX.sub("", n)
    return re.sub(r"[^a-z0-9]", "", n) or name.strip().lower()


def make_key(kind: str, value: str, target: str | None) -> tuple[str, str, str | None]:
    if kind == "breach":
        return (kind, breach_key(value), target)
    return (kind, value, target)


def _merge_value(old: Any, new: Any) -> Any:
    if old is None or old == "" or old == [] or old == {}:
        return new
    if isinstance(old, list) and isinstance(new, list):
        out = list(old)
        for item in new:
            if item not in out:
                out.append(item)
        return out
    if isinstance(old, dict) and isinstance(new, dict):
        merged = dict(old)
        for k, v in new.items():
            merged[k] = _merge_value(merged.get(k), v)
        return merged
    return old


# data of an address built from a name pattern rather than found: 'guess' is "probable" (the company's own
# format) or "possible" (a widespread format); older cases only carry 'probable'
_GUESS_KEYS = ("guess", "probable", "pattern", "rank", "note", "confidence", "context")


def is_guess(data: dict[str, Any]) -> bool:
    """True for an address ECHOINT built from the name and did not find anywhere."""
    return bool(data.get("guess") or data.get("probable"))


@dataclass
class Finding:
    kind: str
    value: str
    source: str
    data: dict[str, Any] = field(default_factory=dict)
    severity: str = "info"
    target: str | None = None  # set when the finding belongs to a pivoted target
    sources: list[str] = field(default_factory=list)
    # provenance: when ECHOINT first and last observed this finding (ISO 8601 UTC)
    observed_first: str = ""
    observed_last: str = ""

    def __post_init__(self) -> None:
        if not self.observed_first:
            self.observed_first = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if not self.observed_last:
            self.observed_last = self.observed_first
        if isinstance(self.kind, Kind):
            self.kind = self.kind.value
        self.value = str(self.value).strip()
        if self.kind in _CASEFOLD_KINDS:
            self.value = self.value.lower().rstrip(".")
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"invalid severity {self.severity!r}")
        if self.source and self.source not in self.sources:
            self.sources.append(self.source)

    @property
    def key(self) -> tuple[str, str, str | None]:
        return make_key(self.kind, self.value, self.target)

    def merge(self, other: "Finding") -> None:
        for s in other.sources:
            if s not in self.sources:
                self.sources.append(s)
        incoming = other.data
        if is_guess(self.data) and not is_guess(other.data):
            # a guessed address turned up for real: the real finding's facts replace the guess
            for k in _GUESS_KEYS:
                self.data.pop(k, None)
        elif is_guess(other.data) and not is_guess(self.data):
            incoming = {k: v for k, v in other.data.items() if k not in _GUESS_KEYS}
        for k, v in incoming.items():
            self.data[k] = _merge_value(self.data.get(k), v)
        if SEVERITY_RANK[other.severity] > SEVERITY_RANK[self.severity]:
            self.severity = other.severity
        self.observed_first = min(self.observed_first, other.observed_first)
        self.observed_last = max(self.observed_last, other.observed_last)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "severity": self.severity,
            "target": self.target,
            "sources": list(self.sources),
            "observed": [self.observed_first, self.observed_last],
            "data": self.data,
        }


def node_id(kind: str | Kind | TargetType, value: str) -> str:
    kind = kind.value if isinstance(kind, enum.Enum) else kind
    value = str(value).strip()
    if kind in _CASEFOLD_KINDS or kind in ("domain", "username"):
        value = value.lower().rstrip(".")
    return f"{kind}:{value}"


def split_node(node: str) -> tuple[str, str]:
    kind, _, value = node.partition(":")
    return kind, value


@dataclass
class Relation:
    """A typed edge between two entities, e.g. person:Jane Doe --works_at--> organization:ACME."""

    src: str
    rel: str
    dst: str
    source: str
    confidence: str = "medium"
    evidence: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.confidence not in CONFIDENCE_RANK:
            raise ValueError(f"invalid confidence {self.confidence!r}")
        if isinstance(self.evidence, str):
            self.evidence = [self.evidence] if self.evidence else []
        if self.source and self.source not in self.sources:
            self.sources.append(self.source)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.src, self.rel, self.dst)

    def merge(self, other: "Relation") -> None:
        # two different modules each giving this edge at high confidence = independent confirmation
        mine = {s for s in self.sources if s not in ("derived", "merge", "")}
        theirs = {s for s in other.sources if s not in ("derived", "merge", "")}
        corroborated = (mine and theirs and not (mine & theirs)
                        and CONFIDENCE_RANK[self.confidence] >= CONFIDENCE_RANK["high"]
                        and CONFIDENCE_RANK[other.confidence] >= CONFIDENCE_RANK["high"])
        for s in other.sources:
            if s not in self.sources:
                self.sources.append(s)
        for e in other.evidence:
            if e not in self.evidence:
                self.evidence.append(e)
        for k, v in other.data.items():
            self.data[k] = _merge_value(self.data.get(k), v)
        if CONFIDENCE_RANK[other.confidence] > CONFIDENCE_RANK[self.confidence]:
            self.confidence = other.confidence
        # independent corroboration raises confidence one step (never to 'confirmed'); edges derived
        # from the same findings are not independent evidence
        independent = [s for s in self.sources if s and s not in ("derived", "merge")]
        if len(set(independent)) >= 2 and self.confidence == "low":
            self.confidence = "medium"
        if corroborated:
            self.confidence = "confirmed"

    def to_dict(self) -> dict[str, Any]:
        return {"src": self.src, "rel": self.rel, "dst": self.dst, "confidence": self.confidence,
                "evidence": self.evidence, "sources": self.sources, "data": self.data}


class ResultSet:
    """Deduplicating store of findings and relations."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str, str | None], Finding] = {}
        self._relations: dict[tuple[str, str, str], Relation] = {}

    def add_relation(self, rel: Relation) -> bool:
        if not rel.src or not rel.dst or rel.src == rel.dst:
            return False
        existing = self._relations.get(rel.key)
        if existing is None:
            self._relations[rel.key] = rel
            return True
        existing.merge(rel)
        return False

    @property
    def relations(self) -> list[Relation]:
        return sorted(self._relations.values(), key=lambda r: (r.src, r.rel, r.dst))

    def add(self, finding: Finding) -> bool:
        """Add a finding. Returns True if it was new, False if merged into an existing one."""
        if not finding.value:
            return False
        existing = self._items.get(finding.key)
        if existing is None:
            self._items[finding.key] = finding
            return True
        existing.merge(finding)
        return False

    def get(self, kind: str | Kind, value: str, target: str | None = None) -> Finding | None:
        kind = kind.value if isinstance(kind, Kind) else kind
        if kind in _CASEFOLD_KINDS:
            value = value.lower().rstrip(".")
        return self._items.get(make_key(kind, value, target))

    def of_kind(self, *kinds: str | Kind) -> list[Finding]:
        wanted = {k.value if isinstance(k, Kind) else k for k in kinds}
        return [f for f in self._items.values() if f.kind in wanted]

    def values(self, kind: str | Kind) -> list[str]:
        return [f.value for f in self.of_kind(kind)]

    def by_kind(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.sorted():
            out.setdefault(f.kind, []).append(f)
        return out

    def sorted(self) -> list[Finding]:
        return sorted(
            self._items.values(),
            key=lambda f: (
                KIND_ORDER.get(f.kind, 99),
                -SEVERITY_RANK[f.severity],
                f.target or "",
                is_guess(f.data),            # guessed addresses after found ones, likeliest first
                f.data.get("rank", 0) if is_guess(f.data) else 0,
                f.value,
            ),
        )

    def severity_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITIES}
        for f in self._items.values():
            counts[f.severity] += 1
        return counts

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Finding]:
        return iter(self._items.values())

    def extend(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            self.add(f)


@dataclass
class ModuleRun:
    name: str
    status: str = "pending"  # ok | error | timeout | skipped
    findings: int = 0
    new: int = 0
    duration: float = 0.0
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    stage: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "findings": self.findings,
            "new": self.new,
            "duration": round(self.duration, 2),
            "error": self.error,
            "notes": self.notes,
            "stage": self.stage,
        }


@dataclass
class ScanReport:
    target: str
    target_type: TargetType
    results: ResultSet = field(default_factory=ResultSet)
    runs: list[ModuleRun] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: float | None = None
    options: dict[str, Any] = field(default_factory=dict)
    tool_version: str = ""

    @property
    def duration(self) -> float:
        return (self.finished or time.time()) - self.started

    def to_dict(self) -> dict[str, Any]:
        by_kind: dict[str, int] = {}
        for f in self.results:
            by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
        return {
            "tool": "ECHOINT",
            "version": self.tool_version,
            "target": self.target,
            "target_type": self.target_type.value,
            "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started)),
            "duration_seconds": round(self.duration, 2),
            "options": self.options,
            "summary": {
                "total": len(self.results),
                "by_kind": dict(sorted(by_kind.items(), key=lambda kv: KIND_ORDER.get(kv[0], 99))),
                "by_severity": self.results.severity_counts(),
            },
            "modules": [r.to_dict() for r in self.runs],
            "findings": [f.to_dict() for f in self.results.sorted()],
            "relations": [r.to_dict() for r in self.results.relations],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanReport":
        """Rebuild a report from its JSON export (used by `echoint show` / `merge`)."""
        report = cls(target=data["target"], target_type=TargetType(data["target_type"]),
                     options=data.get("options", {}), tool_version=data.get("version", ""))
        try:
            report.started = calendar.timegm(time.strptime(data["started"], "%Y-%m-%dT%H:%M:%SZ"))
        except (KeyError, ValueError):
            pass
        report.finished = report.started + float(data.get("duration_seconds") or 0)
        for f in data.get("findings", []):
            seen = f.get("observed") or [data.get("started", ""), data.get("started", "")]
            finding = Finding(kind=f["kind"], value=f["value"], source="", data=f.get("data") or {},
                              severity=f.get("severity", "info"), target=f.get("target"),
                              sources=list(f.get("sources") or []), observed_first=seen[0] or "",
                              observed_last=seen[-1] or "")
            report.results.add(finding)
        for r in data.get("relations", []):
            report.results.add_relation(Relation(src=r["src"], rel=r["rel"], dst=r["dst"], source="",
                                                 confidence=r.get("confidence", "medium"),
                                                 evidence=list(r.get("evidence") or []), data=r.get("data") or {},
                                                 sources=list(r.get("sources") or [])))
        for m in data.get("modules", []):
            report.runs.append(ModuleRun(name=m["name"], status=m.get("status", "ok"), findings=m.get("findings", 0),
                                         new=m.get("new", 0), duration=m.get("duration", 0.0), error=m.get("error"),
                                         notes=m.get("notes") or [], stage=m.get("stage", 1)))
        return report
