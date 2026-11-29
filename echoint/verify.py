"""Check an investigation report (Markdown/text written by an analyst or an AI agent) against its case.

Every URL and email address in the report must be evidence in the case, "confirmed" needs a confirmed
edge, and the report must not contain credentials, hashes, phone numbers or street addresses. This catches
hallucinated links, over-claimed confidence and data-minimisation slips before a report is shared.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from echoint.core.models import ScanReport
from echoint.core.pages import STREET_RE

URL_RE = re.compile(r"https?://[^\s)\]>\"'`|]+")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
HASH_RE = re.compile(r"\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|\$2[aby]\$\d\d\$[./\w]{53})\b", re.I)
SECRET_RE = re.compile(r"(?i)\b(?:password|passwort|kennwort|pwd|passwd)\s*[:=]\s*\S{3,}")
PHONE_RE = re.compile(r"(?<![\w/.-])\+?\d[\d ()/-]{8,}\d(?![\w/.-])")
CONFIRMED_RE = re.compile(r"\bconfirmed\b", re.I)


@dataclass
class Issue:
    line: int
    kind: str
    text: str

    def __str__(self) -> str:
        return f"line {self.line}: [{self.kind}] {self.text}"


def _norm(url: str) -> str:
    url = url.rstrip(".,;:")
    url = re.sub(r"^https?://(?:www\.)?", "", url, flags=re.I)
    return url.split("#", 1)[0].rstrip("/").lower()


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def evidence_index(case: ScanReport) -> tuple[set[str], set[str], list[str]]:
    """(normalised URLs, emails, confirmed-edge labels) the case can back up."""
    urls: set[str] = set()
    emails: set[str] = set()
    blobs: list[str] = [str(case.options)]
    for f in case.results:
        blobs.append(f.value)
        blobs.extend(_strings(f.data))
        if f.kind == "email":
            emails.add(f.value.lower())
    confirmed: list[str] = []
    for r in case.results.relations:
        blobs.extend(r.evidence)
        blobs.extend(_strings(r.data))
        blobs += [r.src, r.dst]
        if r.confidence == "confirmed":
            confirmed += [r.src.partition(":")[2].lower(), r.dst.partition(":")[2].lower()]
    for b in blobs:
        for u in URL_RE.findall(b):
            urls.add(_norm(u))
        for e in EMAIL_RE.findall(b):
            emails.add(e.lower())
    return urls, emails, confirmed


def verify(report_text: str, case: ScanReport, allow_urls: Iterable[str] = ()) -> list[Issue]:
    urls, emails, confirmed = evidence_index(case)
    allowed = {_norm(u) for u in allow_urls}
    issues: list[Issue] = []
    for n, line in enumerate(report_text.splitlines(), 1):
        for u in URL_RE.findall(line):
            nu = _norm(u)
            if nu in urls or nu in allowed or any(nu.startswith(a) for a in allowed if a):
                continue
            # a deeper link into a page the case holds (anchors, query strings) is fine
            if not any(nu.split("?")[0] == e.split("?")[0] for e in urls):
                issues.append(Issue(n, "unsupported-url", f"{u} is not evidence in the case"))
        for e in EMAIL_RE.findall(line):
            if e.lower() not in emails:
                issues.append(Issue(n, "unsupported-email", f"{e} is not in the case"))
        claims = [m for m in CONFIRMED_RE.finditer(line)
                  if not re.search(r"\b(?:no|not|never|isn't|aren't|wasn't|un|without)\s*$", line[max(0, m.start() - 12):m.start()], re.I)]
        if claims:
            low = line.lower()
            if not any(c and c in low for c in confirmed):
                issues.append(Issue(n, "over-claim", "says 'confirmed' but the case has no confirmed edge for it "
                                                     "(agents may assert at most 'high')"))
        if HASH_RE.search(line) or SECRET_RE.search(line):
            issues.append(Issue(n, "credential", "looks like a password, hash or credential fragment - remove it"))
        if PHONE_RE.search(line) and not URL_RE.search(line):
            issues.append(Issue(n, "minimise", "phone number in the report - leave it out"))
        if STREET_RE.search(line):
            issues.append(Issue(n, "minimise", "street address in the report - leave it out"))
    return issues
