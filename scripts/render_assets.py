"""Regenerate README assets: banner.png and console screenshots of the fictional demo case.

    python scripts/render_assets.py
Needs a Chromium-based browser (Edge/Chrome/Chromium) and Pillow.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
]


def browser() -> str:
    for c in CANDIDATES:
        if Path(c).exists():
            return c
    for name in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge", "msedge", "chrome"):
        if found := shutil.which(name):
            return found
    sys.exit("no Chromium-based browser found")


def shot(url: str, out: Path, width: int, height: int, wait_ms: int = 6000) -> None:
    from PIL import Image

    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "raw.png"
        # render taller than needed: headless viewports are slightly shorter than the window
        subprocess.run([browser(), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                        "--disable-extensions", "--force-prefers-reduced-motion", "--force-device-scale-factor=1",
                        f"--window-size={width},{height + 160}", f"--virtual-time-budget={wait_ms}",
                        f"--user-data-dir={Path(tmp) / 'profile'}", f"--screenshot={raw}", url],
                       check=False, capture_output=True, timeout=120)
        Image.open(raw).crop((0, 0, width, height)).save(out, optimize=True)
    print("wrote", out.relative_to(ROOT))


def main() -> None:
    sys.path.insert(0, str(ROOT))
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_demo.py"), str(ROOT / "docs" / "demo")], check=True)
    demo = (ROOT / "docs" / "demo" / "case.html").as_uri()
    shot((ROOT / "assets" / "banner.html").as_uri(), ROOT / "assets" / "banner.png", 2560, 840, 1500)
    for view, h in (("overview", 1240), ("identity", 1100), ("graph", 1000), ("findings", 1000)):
        shot(f"{demo}#/{view}", ROOT / "assets" / "screenshots" / f"console-{view}.png", 1600, h)


if __name__ == "__main__":
    os.chdir(ROOT)
    main()
