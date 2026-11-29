"""Case metadata (meta.json in a case folder): purpose, authorisation, subject, legal basis, retention.

Under GDPR the legitimate-interest assessment must be documented *before* processing, and personal data
must not be kept longer than the purpose needs. `echoint case init` records both; scans run with
`--case DIR` inherit the purpose and subject; `echoint prune` deletes cases whose retention has expired.
"""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path

META = "meta.json"
SUBJECTS = ("self", "organisation", "public", "private", "unknown")


@dataclass
class CaseMeta:
    title: str = ""
    purpose: str = ""
    subject: str = "unknown"          # self | organisation | public | private | unknown
    authorisation: str = ""           # engagement / ticket / letter reference, or "own data"
    legal_basis: str = ""             # e.g. "GDPR Art. 6(1)(f) legitimate interest - LIA documented 2026-11-29"
    lia: str = ""                     # legitimate-interest assessment notes (purpose, necessity, balancing)
    retain_until: str = ""            # ISO date after which `echoint prune` deletes the case
    notice: str = ""                  # Art. 14 information status, e.g. "not required (self-audit)"
    created: str = field(default_factory=lambda: time.strftime("%Y-%m-%d"))

    def expired(self, today: date | None = None) -> bool:
        if not self.retain_until:
            return False
        try:
            return date.fromisoformat(self.retain_until) < (today or date.today())
        except ValueError:
            return False

    def to_dict(self) -> dict:
        return asdict(self)


def load_meta(case_dir: str | Path) -> CaseMeta | None:
    path = Path(case_dir) / META
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    known = {k: v for k, v in raw.items() if k in CaseMeta.__dataclass_fields__}
    return CaseMeta(**known)


def init_case(case_dir: str | Path, *, title: str, purpose: str, subject: str, authorisation: str = "",
              legal_basis: str = "", lia: str = "", retention_days: int | None = 90, notice: str = "",
              force: bool = False) -> Path:
    if subject not in SUBJECTS:
        raise ValueError(f"subject must be one of {', '.join(SUBJECTS)}")
    if not purpose.strip():
        raise ValueError("a case needs a documented purpose")
    folder = Path(case_dir)
    path = folder / META
    if path.exists() and not force:
        raise FileExistsError(f"{path} exists - use --force to replace it")
    folder.mkdir(parents=True, exist_ok=True)
    until = (date.today() + timedelta(days=retention_days)).isoformat() if retention_days else ""
    meta = CaseMeta(title=title or folder.name, purpose=purpose.strip(), subject=subject, authorisation=authorisation,
                    legal_basis=legal_basis, lia=lia, retain_until=until, notice=notice)
    path.write_text(json.dumps(meta.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def expired_cases(root: str | Path, today: date | None = None) -> list[tuple[Path, CaseMeta]]:
    out = []
    for folder in sorted(Path(root).iterdir()) if Path(root).is_dir() else []:
        meta = load_meta(folder) if folder.is_dir() else None
        if meta and meta.expired(today):
            out.append((folder, meta))
    return out


def prune(root: str | Path, *, apply: bool = False, today: date | None = None) -> list[Path]:
    """Delete case folders past their retain_until date. Without apply=True, only lists them."""
    root = Path(root).resolve()
    removed = []
    for folder, _ in expired_cases(root, today):
        folder = folder.resolve()
        if root not in folder.parents:   # never leave the cases root
            continue
        if apply:
            shutil.rmtree(folder)
        removed.append(folder)
    return removed
