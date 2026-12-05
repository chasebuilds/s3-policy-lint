"""Command line: scan, explain, demo, checks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, demo, render
from . import loader as L
from . import policy as POL
from .profile import SEVERITIES, ProfileError
from .profile import load as load_profile
from .scan import CHECKS, fails, scan_dir


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _accounts(values: list[str]) -> list[str]:
    out = []
    for v in values:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        prof = load_profile(args.profile)
    except ProfileError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    prof.trusted_accounts = sorted(set(prof.trusted_accounts) | set(_accounts(args.trusted_accounts)))
    prof.intended_public = sorted(set(prof.intended_public) | set(args.intended_public))
    try:
        result = scan_dir(args.dir, prof, args.account_id or "")
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    _write(render.render(result, args.format), args.output)
    if args.output and not args.quiet:
        s = result.summary()
        print(f"{s['buckets']} buckets, {s['public']} public, {s['blocked_by_bpa']} blocked by BPA, "
              f"{s['findings']} findings -> {Path(args.output).name}", file=sys.stderr)
    return 1 if fails(result, args.fail_on) else 0


def cmd_explain(args: argparse.Namespace) -> int:
    path = Path(args.policy)
    if not path.is_file():
        print(f"error: file not found: {path.name}", file=sys.stderr)
        return 2
    ex = L.read_file(path)
    if ex.status == L.INVALID:
        pa = POL.PolicyAnalysis(bucket=args.bucket or "example-bucket", error=ex.error)
    elif ex.status != L.OK:
        pa = POL.PolicyAnalysis(bucket=args.bucket or "example-bucket", error="file holds no policy")
    else:
        try:
            doc = POL.load_document(ex.data)
            pa = POL.analyze(doc, args.bucket or POL.guess_bucket(doc))
        except POL.PolicyError as e:
            pa = POL.PolicyAnalysis(bucket=args.bucket or "example-bucket", error=str(e))
    _write(render.explain_json(pa) if args.format == "json" else render.explain_text(pa), args.output)
    if pa.error:
        return 2
    return 1 if (args.fail_on_public and pa.public) else 0


def cmd_demo(args: argparse.Namespace) -> int:
    out = Path(args.out)
    exports = demo.write_exports(out / "exports")
    prof = load_profile("default")
    prof.trusted_accounts = list(demo.TRUSTED)
    result = scan_dir(str(exports), prof)
    (out / "report.html").write_text(render.to_html(result), encoding="utf-8", newline="\n")
    (out / "findings.json").write_text(render.to_json(result), encoding="utf-8", newline="\n")
    s = result.summary()
    print(f"demo: {s['buckets']} synthetic buckets, {s['public']} public, {s['blocked_by_bpa']} blocked by BPA, "
          f"{s['private']} private, {s['findings']} findings")
    print(f"wrote {out.name}/exports, {out.name}/report.html, {out.name}/findings.json")
    return 0


def cmd_checks(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps({k: {"title": t, "severity": s, "fix": f} for k, (t, s, f) in CHECKS.items()},
                         indent=2, sort_keys=True))
    else:
        for cid, (title, sev, _) in CHECKS.items():
            print(f"{cid}  {sev:8}  {title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="s3-policy-lint", description="Offline Amazon S3 bucket exposure auditor.")
    p.add_argument("--version", action="version", version=f"s3-policy-lint {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a directory of exported bucket JSON")
    s.add_argument("dir")
    s.add_argument("--profile", default="default", help="profile TOML path or built-in name (default, strict)")
    s.add_argument("--trusted-accounts", action="append", default=[], metavar="ID[,ID]")
    s.add_argument("--account-id", default="", help="account that owns the buckets")
    s.add_argument("--intended-public", action="append", default=[], metavar="BUCKET")
    s.add_argument("--format", choices=render.FORMATS, default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", choices=(*SEVERITIES, "none"), default="none",
                   help="exit 1 if any finding is at or above this severity")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("explain", help="explain each statement of one policy")
    e.add_argument("policy")
    e.add_argument("--bucket", help="bucket name (guessed from Resource if omitted)")
    e.add_argument("--format", choices=("text", "json"), default="text")
    e.add_argument("-o", "--output")
    e.add_argument("--fail-on-public", action="store_true")
    e.set_defaults(func=cmd_explain)

    d = sub.add_parser("demo", help="write synthetic exports and a demo report")
    d.add_argument("--out", default="s3-policy-lint-demo")
    d.set_defaults(func=cmd_demo)

    c = sub.add_parser("checks", help="list checks")
    c.add_argument("--format", choices=("text", "json"), default="text")
    c.set_defaults(func=cmd_checks)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
