"""Rebuild docs/report.html from the synthetic demo and capture screenshots with
headless Microsoft Edge (or Chrome). Run from the repo root:

    python docs/screenshot.py

Needs a Chromium-based browser on the machine; set BROWSER to its path if it is not
found. The report makes no network requests.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from s3_policy_lint import demo, render  # noqa: E402
from s3_policy_lint.profile import load  # noqa: E402
from s3_policy_lint.scan import scan_dir  # noqa: E402

SHOTS = [("overview-light.png", "overview&theme=light"), ("findings-dark.png", "findings&theme=dark")]
CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "msedge", "microsoft-edge", "google-chrome", "chromium",
]


def find_browser() -> str:
    env = os.environ.get("BROWSER")
    if env:
        return env
    for c in CANDIDATES:
        if Path(c).is_file():
            return c
        found = shutil.which(c)
        if found:
            return found
    raise SystemExit("no Chromium-based browser found; set BROWSER")


def build_report(out: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        exports = demo.write_exports(Path(tmp) / "demo-exports")
        prof = load("default")
        prof.trusted_accounts = list(demo.TRUSTED)
        result = scan_dir(str(exports), prof)
    out.write_text(render.to_html(result), encoding="utf-8", newline="\n")


def main() -> None:
    docs = ROOT / "docs"
    report = docs / "report.html"
    build_report(report)
    browser = find_browser()
    for name, frag in SHOTS:
        with tempfile.TemporaryDirectory() as profile_dir:
            subprocess.run([
                browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                f"--user-data-dir={profile_dir}", "--window-size=1280,1500", "--force-prefers-reduced-motion",
                "--virtual-time-budget=3000", f"--screenshot={docs / name}", report.as_uri() + "#" + frag,
            ], check=True, timeout=120, capture_output=True)
        print(f"wrote docs/{name}")


if __name__ == "__main__":
    main()
