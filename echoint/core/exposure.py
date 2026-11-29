"""Credential exposure and people <-> address linking.

ECHOINT never retrieves, stores or shows passwords or hashes. It records *that* a password was exposed,
how (plaintext / hash / hint / infostealer) and when, using the metadata breach services publish:
HIBP data classes, XposedOrNot ``password_risk``, LeakCheck leaked-field names and infostealer hits.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from echoint.core.models import Finding, Relation, node_id
from echoint.core.names import email_candidates, split_name

# HIBP data classes that mean a password (or something equivalent) left the service
_PW_CLASSES = {"passwords": "password", "historical passwords": "password", "password hints": "hint",
               "password strengths": "password", "auth tokens": "token", "security questions and answers": "hint"}
# XposedOrNot password_risk -> exposure
_XON_RISK = {"plaintext": "plaintext", "easytocrack": "weak hash", "hardtocrack": "strong hash", "unknown": "password"}
EXPOSURE_LABEL = {
    "plaintext": "password leaked in plaintext",
    "weak hash": "password leaked as an easy-to-crack hash",
    "strong hash": "password leaked as a strong hash",
    "password": "password leaked (format unknown)",
    "hint": "password hint or security answer leaked",
    "token": "auth tokens leaked",
    "stolen": "credentials stolen by infostealer malware",
}
EXPOSURE_RANK = {"stolen": 6, "plaintext": 5, "weak hash": 4, "password": 3, "token": 3, "strong hash": 2, "hint": 1}

# address patterns that pin an address to one person, and how strongly
_PATTERN_CONF = {"first.last": "high", "firstlast": "high", "first_last": "high", "first-last": "high",
                 "last.first": "high", "flast": "medium", "f.last": "medium", "firstl": "medium", "lastf": "medium"}


def password_exposure(f: Finding) -> str | None:
    """How a breach / stealer / leak finding exposed credentials, or None if it didn't."""
    d = f.data
    if f.kind == "stealer":
        return "stolen"
    if f.kind != "breach" or d.get("fabricated") or d.get("spam_list"):
        return None
    if d.get("stealer_log"):
        return "stolen"       # HIBP stealer-log breach: credentials captured by malware
    found = None
    for c in d.get("data_classes") or []:
        kind = _PW_CLASSES.get(str(c).strip().lower())
        if kind and (found is None or EXPOSURE_RANK[kind] > EXPOSURE_RANK[found]):
            found = kind
    risk = str(d.get("password_risk") or "").lower().replace(" ", "")
    if risk in _XON_RISK and risk != "unknown":
        return _XON_RISK[risk]          # XposedOrNot states how the password was stored
    if found:
        return found                    # "unknown" risk only counts when the data classes list passwords
    if d.get("password_leaked") is True:
        return "password"
    return None


def credential_confidence(f: Finding) -> str:
    """How sure the exposure edge is: verified breach or malware log > unverified > address-level hint."""
    d = f.data
    if f.kind == "stealer" or d.get("stealer_log"):
        return "high"
    if d.get("password_scope") == "address":
        return "low"                    # the service said 'a password leaked somewhere', not in this source
    if d.get("verified") is False:
        return "medium"
    return "high" if d.get("verified") or d.get("password_risk") else "medium"


def credential_data(f: Finding) -> dict[str, Any]:
    """Edge data for a credential exposure: never values, only facts about the exposure."""
    exp = password_exposure(f) or ""
    out: dict[str, Any] = {"exposure": exp, "label": EXPOSURE_LABEL.get(exp, "")}
    d = f.data
    # where the claim about the password comes from
    out["basis"] = ("infostealer log" if exp == "stolen" else
                    "XposedOrNot password_risk" if str(d.get("password_risk") or "").lower() not in ("", "unknown") else
                    "LeakCheck: password field leaked for this address in some source" if d.get("password_scope") == "address" else
                    "breach data classes")
    if d.get("added"):
        out["added"] = d["added"]       # when the breach was loaded into HIBP (breach_date is often a guess)
    for key in ("breach_date", "date_compromised", "verified", "stealer_family"):
        if f.data.get(key) not in (None, "", []):
            out[key] = f.data[key]
    if f.data.get("websites"):
        out["captured_sites"] = len(f.data["websites"])
    if f.data.get("corporate_services") is not None:
        out["corporate_logins"] = f.data["corporate_services"]
    return out


def _person_names(findings: Iterable[Finding]) -> list[str]:
    out = []
    for f in findings:
        if f.kind == "person" and len(f.value.split()) >= 2 and len(f.value) <= 60:
            out.append(f.value)
    return out


def link_people_to_emails(findings: list[Finding], root_people: Iterable[str] = ()) -> list[Relation]:
    """person -uses_email-> email when an address follows a personal pattern of that person's name.

    'jane.doe@acme.example' <-> 'Jane Doe' is high confidence; initials-based patterns are medium.
    Role inboxes and first-name-only addresses are never linked.
    """
    people = list(dict.fromkeys([*root_people, *_person_names(findings)]))
    emails = {f.value.lower(): f for f in findings if f.kind == "email" and "@" in f.value
              and not f.data.get("role_address")}
    if not people or not emails:
        return []
    domains = {e.rpartition("@")[2] for e in emails}
    out: list[Relation] = []
    for name in people:
        first, last, _ = split_name(re.sub(r"^(?:dr|prof)\.?\s+", "", name, flags=re.I))
        if not last:
            continue
        for domain in domains:
            for addr, pattern in email_candidates(first, last, domain):
                conf = _PATTERN_CONF.get(pattern)
                if conf and addr in emails:
                    out.append(Relation(node_id("person", name), "uses_email", node_id("email", emails[addr].value),
                                        "derived", conf, evidence=[f"address follows the {pattern} pattern"],
                                        data={"pattern": pattern}))
    return out


def email_pattern(findings: list[Finding], domain: str) -> tuple[str, int] | None:
    """Most common personal address pattern at *domain*, from addresses linked to known names."""
    counts: dict[str, int] = {}
    for r in link_people_to_emails(findings):
        if r.dst.endswith("@" + domain):
            counts[r.data["pattern"]] = counts.get(r.data["pattern"], 0) + 1
    if not counts:
        return None
    pattern, n = max(counts.items(), key=lambda kv: kv[1])
    return pattern, n


def apply_pattern(name: str, pattern: str, domain: str) -> str | None:
    first, last, _ = split_name(name)
    for addr, p in email_candidates(first, last, domain):
        if p == pattern:
            return addr
    return None
