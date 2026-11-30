"""Request budgets that outlive a single scan, for sources with hourly limits.

The Handelsregister portal allows 60 retrievals an hour per client and blocks clients that exceed it, so
ECHOINT keeps a rolling one-hour log of its own requests on disk and never spends more than its budget,
however many scans run in that hour.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any


def state_dir(settings: dict[str, Any] | None = None) -> Path:
    """Where ECHOINT keeps small state files: ECHOINT_STATE_DIR, settings.state_dir, else next to the config."""
    if env := os.environ.get("ECHOINT_STATE_DIR"):
        return Path(env)
    if settings and settings.get("state_dir"):
        return Path(str(settings["state_dir"])).expanduser()
    from echoint.config import default_config_path

    return default_config_path().parent / "state"


class HourlyBudget:
    """At most *per_hour* requests in any rolling hour, counted across scans and processes."""

    def __init__(self, name: str, per_hour: int, directory: Path) -> None:
        self.name = name
        self.per_hour = max(0, int(per_hour))
        self.path = directory / f"budget-{name}.json"
        self._memory: list[float] | None = None   # used when the state file can't be written

    def _stamps(self) -> list[float]:
        if self._memory is not None:
            stamps = self._memory
        else:
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                stamps = [float(t) for t in raw if isinstance(t, (int, float))]
            except (OSError, ValueError, TypeError):
                stamps = []
        now = time.time()
        return [t for t in stamps if 0 <= now - t < 3600]

    def _save(self, stamps: list[float]) -> None:
        if self._memory is not None:
            self._memory = stamps
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(stamps), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            self._memory = stamps

    def remaining(self) -> int:
        return max(0, self.per_hour - len(self._stamps()))

    def take(self, n: int = 1) -> bool:
        """Spend *n* requests if the budget allows; False (and nothing spent) otherwise."""
        stamps = self._stamps()
        if len(stamps) + n > self.per_hour:
            return False
        self._save(stamps + [time.time()] * n)
        return True

    def free_at(self, n: int = 1) -> float:
        """Unix time when *n* requests fit into the budget again."""
        stamps = sorted(self._stamps())
        over = len(stamps) + n - self.per_hour
        if over <= 0:
            return time.time()
        return stamps[min(over, len(stamps)) - 1] + 3600
