"""Repository hygiene: no em dashes, no local paths in committed docs, README links."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EM_DASH = chr(0x2014)
SKIP_DIRS = {"venv", ".venv", "env", "build", "dist", "__pycache__", "node_modules"}
TEXT_EXT = {".py", ".md", ".toml", ".yml", ".yaml", ".html", ".json", ".txt", ".cfg", ".csv", ""}
ABS_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|[\\/](Users|home)[\\/]")


def repo_files():
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT).parts
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel):
            continue
        if any(part.startswith(".") and part != ".github" for part in rel[:-1]):
            continue
        if p.is_file() and p.suffix.lower() in TEXT_EXT:
            yield p


def test_no_em_dashes():
    bad = [p.relative_to(ROOT).as_posix() for p in repo_files()
           if EM_DASH in p.read_text(encoding="utf-8", errors="ignore")]
    assert bad == []


def test_walk_includes_github_dir():
    assert any(".github" in p.parts for p in repo_files())


def test_no_absolute_paths_in_docs_and_demo():
    targets = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.html")), *sorted((ROOT / "demo").rglob("*.json"))]
    bad = [p.relative_to(ROOT).as_posix() for p in targets if p.is_file()
           and ABS_PATH.search(p.read_text(encoding="utf-8"))]
    assert bad == []


ALLOWED_URL_PREFIXES = (
    "https://github.com/chasebuilds/",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security_iam_service-with-iam.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html",
    "https://json.schemastore.org/sarif-2.1.0.json",
)


def test_readme_urls_allowlisted():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    urls = re.findall(r"https?://[^\s)>\"'`]+", text)
    assert urls
    bad = [u for u in urls if not u.startswith(ALLOWED_URL_PREFIXES)]
    assert bad == []


def test_license_holder():
    assert "Copyright (c) 2026 chasebuilds" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_screenshots_present():
    for name in ("overview-light.png", "findings-dark.png"):
        data = (ROOT / "docs" / name).read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n"


def test_docs_report_matches_demo():
    """docs/report.html is the demo report; regenerate with docs/screenshot.py."""
    import tempfile

    from s3_policy_lint import demo, render
    from s3_policy_lint.profile import load
    from s3_policy_lint.scan import scan_dir

    with tempfile.TemporaryDirectory() as tmp:
        exports = demo.write_exports(Path(tmp) / "demo-exports")
        prof = load("default")
        prof.trusted_accounts = list(demo.TRUSTED)
        html = render.to_html(scan_dir(str(exports), prof))
    assert (ROOT / "docs" / "report.html").read_text(encoding="utf-8") == html


def test_demo_dir_matches_generator():
    import tempfile

    from s3_policy_lint import demo

    with tempfile.TemporaryDirectory() as tmp:
        fresh = demo.write_exports(Path(tmp) / "exports")
        committed = ROOT / "demo" / "exports"
        a = sorted(p.relative_to(fresh).as_posix() for p in fresh.rglob("*.json"))
        b = sorted(p.relative_to(committed).as_posix() for p in committed.rglob("*.json"))
        assert a == b
        for rel in a:
            assert (fresh / rel).read_text(encoding="utf-8") == (committed / rel).read_text(encoding="utf-8")
