"""Output formats: text, json, csv, sarif, html."""

from __future__ import annotations

import csv
import io
import json
from importlib import resources

from . import __version__
from . import actions as A
from .loader import OPTIONAL_COMMANDS
from .policy import PolicyAnalysis
from .scan import CHECKS, ScanResult

FORMATS = ("text", "json", "csv", "sarif", "html")


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["severity", "check_id", "bucket", "title", "evidence", "fix"])
    for f in result.findings:
        w.writerow([f.severity, f.check_id, f.bucket, f.title, f.evidence, f.fix])
    return buf.getvalue()


def to_text(result: ScanResult) -> str:
    s = result.summary()
    lines = [
        f"s3-policy-lint {__version__}  profile={result.profile.name}  account={result.account_id or 'unknown'}",
        f"buckets: {s['buckets']}  public: {s['public']}  blocked by BPA: {s['blocked_by_bpa']}  "
        f"private: {s['private']}",
        "findings: " + "  ".join(f"{k}={v}" for k, v in s["by_severity"].items()),
        "",
    ]
    for b in result.buckets:
        exp = b.exposure
        lines.append(f"== {b.name}  [{exp['state']}]")
        for e in exp["effective"]:
            lines.append(f"   PUBLIC  {e['source']}: {A.CATEGORY_LABELS[e['category']]} ({e['detail']})")
        for e in exp["blocked_by_bpa"]:
            lines.append(f"   BLOCKED {e['source']}: {A.CATEGORY_LABELS[e['category']]} ({e['detail']}) "
                         f"by {e['blocked_by']}")
        missing = [c for c, st in b.collected.items() if st == "not collected" and c not in OPTIONAL_COMMANDS]
        if missing:
            lines.append(f"   not collected: {', '.join(missing)}")
        for f in b.findings:
            lines.append(f"   {f.severity.upper():8} {f.check_id} {f.title}")
            lines.append(f"            {f.evidence}")
        lines.append("")
    acct = [f for f in result.findings if f.bucket == "(account)"]
    if acct:
        lines.append("== account")
        for f in acct:
            lines.append(f"   {f.severity.upper():8} {f.check_id} {f.title}")
            lines.append(f"            {f.evidence}")
        lines.append("")
    return "\n".join(lines)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(result: ScanResult) -> str:
    """SARIF-like JSON (2.1.0 shape). Locations are logical (bucket names), not files."""
    used = sorted({f.check_id for f in result.findings})
    rules = [{"id": cid, "name": CHECKS[cid][0], "shortDescription": {"text": CHECKS[cid][0]},
              "help": {"text": CHECKS[cid][2]}, "properties": {"defaultSeverity": CHECKS[cid][1]}} for cid in used]
    results = [{
        "ruleId": f.check_id,
        "level": _SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.title}: {f.evidence}"},
        "locations": [{"logicalLocations": [{"name": f.bucket, "kind": "resource"}]}],
        "properties": {"severity": f.severity},
    } for f in result.findings]
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "s3-policy-lint", "version": __version__,
                                      "informationUri": "https://github.com/chasebuilds/s3-policy-lint",
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def to_html(result: ScanResult) -> str:
    data = result.to_dict()
    data["checks"] = {cid: {"title": t, "severity": s, "fix": f} for cid, (t, s, f) in CHECKS.items()}
    data["version"] = __version__
    payload = json.dumps(data, sort_keys=True).replace("</", "<\\/").replace("<!--", "<\\!--")
    tpl = resources.files("s3_policy_lint").joinpath("report_template.html").read_text(encoding="utf-8")
    return tpl.replace("__REPORT_DATA__", payload)


def render(result: ScanResult, fmt: str) -> str:
    return {"text": to_text, "json": to_json, "csv": to_csv, "sarif": to_sarif, "html": to_html}[fmt](result)


# ---------- explain ----------

def explain_text(pa: PolicyAnalysis) -> str:
    if pa.error:
        return f"Policy could not be evaluated: {pa.error}\n"
    lines = [f"Policy for bucket {pa.bucket}: {'PUBLIC' if pa.public else 'not public'}"]
    tls = pa.tls_deny
    lines.append(f"Insecure-transport deny: {tls or 'missing'}")
    if pa.duplicate_sids:
        lines.append(f"Duplicate Sids: {', '.join(pa.duplicate_sids)}")
    lines.append("")
    for sa in pa.statements:
        lines.append(f"[{sa.stmt.index + 1}] {sa.reading}")
        lines.append(f"    verdict: {'PUBLIC' if sa.public else 'not public'}. {sa.why}")
        for v in sa.cond.verdicts:
            if sa.stmt.effect == "Deny":
                lines.append(f"    condition {v.operator} {v.key} {v.values}: the deny applies when this matches")
                continue
            mark = "narrows" if v.narrowing else ("weak" if v.weak else "does not narrow")
            lines.append(f"    condition {v.operator} {v.key}: {mark}. {v.reason}")
            if v.caveat:
                lines.append(f"      caveat: {v.caveat}")
        if sa.cross_accounts:
            lines.append(f"    accounts named: {', '.join(sorted(sa.cross_accounts))}")
        if sa.never_matches:
            lines.append(f"    never matches: {sa.never_matches}")
        for p in sa.stmt.problems:
            lines.append(f"    problem: {p}")
        lines.append("")
    return "\n".join(lines)


def explain_json(pa: PolicyAnalysis) -> str:
    d = {"bucket": pa.bucket, **pa.to_dict()}
    return json.dumps(d, indent=2, sort_keys=True) + "\n"
