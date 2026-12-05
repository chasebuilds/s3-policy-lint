import csv
import io
import json
import re
from pathlib import Path

import pytest

from s3_policy_lint import cli, demo, render
from s3_policy_lint.profile import load
from s3_policy_lint.scan import scan_dir

ABS_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|[\\/](Users|home)[\\/]")


@pytest.fixture(scope="module")
def exports(tmp_path_factory):
    return demo.write_exports(tmp_path_factory.mktemp("demo") / "exports")


@pytest.fixture(scope="module")
def result(exports):
    prof = load("default")
    prof.trusted_accounts = list(demo.TRUSTED)
    return scan_dir(str(exports), prof)


def run_cli(args, capsys):
    code = cli.main(args)
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.mark.parametrize("fmt", render.FORMATS)
def test_scan_each_format_to_file(exports, tmp_path, capsys, fmt):
    out = tmp_path / f"report.{fmt}"
    code, _, err = run_cli(["scan", str(exports), "--format", fmt, "-o", str(out),
                            "--trusted-accounts", demo.PARTNER], capsys)
    assert code == 0
    text = out.read_text(encoding="utf-8")
    assert text
    assert not ABS_PATH.search(text), fmt
    assert not ABS_PATH.search(err)
    if fmt in ("json", "sarif"):
        json.loads(text)


@pytest.mark.parametrize("fmt", render.FORMATS)
def test_outputs_deterministic(exports, capsys, fmt):
    a = run_cli(["scan", str(exports), "--format", fmt], capsys)[1]
    b = run_cli(["scan", str(exports), "--format", fmt], capsys)[1]
    assert a == b


def test_fail_on(exports, capsys):
    assert run_cli(["scan", str(exports), "--fail-on", "critical", "-q"], capsys)[0] == 1
    assert run_cli(["scan", str(exports), "--fail-on", "none"], capsys)[0] == 0


def test_fail_on_threshold_not_reached(tmp_path, capsys):
    d = tmp_path / "x" / "example-only"
    d.mkdir(parents=True)
    (d / "get-bucket-logging.json").write_text("{}", encoding="utf-8")
    assert run_cli(["scan", str(tmp_path / "x"), "--fail-on", "high"], capsys)[0] == 0
    assert run_cli(["scan", str(tmp_path / "x"), "--fail-on", "low"], capsys)[0] == 1


def test_scan_missing_dir(tmp_path, capsys):
    code, _, err = run_cli(["scan", str(tmp_path / "nope")], capsys)
    assert code == 2 and "not found" in err and str(tmp_path) not in err


def test_scan_bad_profile(exports, capsys):
    code, _, err = run_cli(["scan", str(exports), "--profile", "nope"], capsys)
    assert code == 2 and "profile" in err


def test_trusted_accounts_comma_list(exports, capsys):
    out = run_cli(["scan", str(exports), "--format", "json", "--trusted-accounts",
                   f"{demo.PARTNER},{demo.STRANGER}"], capsys)[1]
    assert not [f for f in json.loads(out)["findings"] if f["check_id"] == "S3L009"]


def test_json_summary(result):
    d = json.loads(render.to_json(result))
    s = d["summary"]
    assert s["buckets"] == len(demo.build())
    assert s["public"] + s["blocked_by_bpa"] + s["private"] == s["buckets"]
    assert d["account_id"] == demo.OWNER


def test_demo_expected_states(result):
    state = {b.name: b.exposure["state"] for b in result.buckets}
    assert state["example-corp-website"] == "public"
    assert state["example-corp-legacy-assets"] == "blocked"
    assert state["example-corp-rpb-blocked"] == "blocked"
    assert state["example-corp-vpce-data"] == "private"
    assert state["example-corp-hotlink-assets"] == "public"
    assert state["example-corp-uploads-open"] == "public"
    assert state["example-corp-hygiene"] == "private"
    assert state["example-corp-reports"] == "public"


def test_csv(result):
    rows = list(csv.reader(io.StringIO(render.to_csv(result))))
    assert rows[0] == ["severity", "check_id", "bucket", "title", "evidence", "fix"]
    assert len(rows) == len(result.findings) + 1


def test_sarif_shape(result):
    d = json.loads(render.to_sarif(result))
    run = d["runs"][0]
    assert d["version"] == "2.1.0"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {f.check_id for f in result.findings}
    assert run["results"][0]["level"] == "error"


def test_text_mentions_states(result):
    t = render.to_text(result)
    assert "[public]" in t and "[blocked]" in t and "BLOCKED" in t
    assert "not collected: get-public-access-block" in t
    assert "get-bucket-policy-status" not in t.split("example-corp-partial-export", 1)[1].split("==", 1)[0]


def test_html_self_contained(result):
    html = render.to_html(result)
    assert "__REPORT_DATA__" not in html
    assert "<title>S3 Exposure Report</title>" in html
    assert "prefers-reduced-motion" in html and 'data-theme="dark"' in html
    assert not re.search(r"""(src|href)=["']https?://""", html)
    assert "fonts.googleapis" not in html
    assert "@import" not in html
    for view in ("overview", "findings", "matrix", "policies"):
        assert f'data-view="{view}"' in html


def test_html_escapes_script_close(tmp_path, capsys):
    d = tmp_path / "in" / "example-x"
    d.mkdir(parents=True)
    pol = {"Statement": [{"Sid": "</script><b>", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                          "Resource": "arn:aws:s3:::example-x/*"}]}
    (d / "get-bucket-policy.json").write_text(json.dumps({"Policy": json.dumps(pol)}), encoding="utf-8")
    out = tmp_path / "r.html"
    run_cli(["scan", str(tmp_path / "in"), "--format", "html", "-o", str(out)], capsys)
    html = out.read_text(encoding="utf-8")
    assert html.count("</script>") == 2  # only the two real closing tags


def test_explain_text(tmp_path, capsys):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "Pub", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::example-corp-site/*"},
        {"Sid": "Vpce", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::example-corp-site/*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}]}),
        encoding="utf-8")
    code, out, _ = run_cli(["explain", str(p)], capsys)
    assert code == 0
    assert "Policy for bucket example-corp-site: PUBLIC" in out
    assert "verdict: PUBLIC" in out and "verdict: not public" in out
    assert "narrows" in out
    assert run_cli(["explain", str(p), "--fail-on-public"], capsys)[0] == 1


def test_explain_json_and_wrapped(tmp_path, capsys):
    p = tmp_path / "get-bucket-policy.json"
    inner = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "444455556666"}, "Action": "s3:ListBucket",
                            "Resource": "arn:aws:s3:::example-b"}]}
    p.write_text(json.dumps({"Policy": json.dumps(inner)}), encoding="utf-8")
    code, out, _ = run_cli(["explain", str(p), "--format", "json"], capsys)
    d = json.loads(out)
    assert code == 0 and d["bucket"] == "example-b" and d["public"] is False
    assert d["statements"][0]["cross_accounts"] == ["444455556666"]


def test_explain_bucket_override(tmp_path, capsys):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                            "Resource": "arn:aws:s3:::example-a/*"}]}), encoding="utf-8")
    out = run_cli(["explain", str(p), "--bucket", "example-z"], capsys)[1]
    assert "example-z: not public" in out


def test_explain_invalid(tmp_path, capsys):
    p = tmp_path / "bad.json"
    p.write_text('{"Policy": "{oops"}', encoding="utf-8")
    code, out, _ = run_cli(["explain", str(p)], capsys)
    assert code == 2 and "could not be evaluated" in out


def test_explain_missing_file(tmp_path, capsys):
    assert run_cli(["explain", str(tmp_path / "none.json")], capsys)[0] == 2


def test_demo_command(tmp_path, capsys):
    code, out, _ = run_cli(["demo", "--out", str(tmp_path / "d")], capsys)
    assert code == 0 and "synthetic buckets" in out
    assert (tmp_path / "d" / "report.html").is_file()
    assert not ABS_PATH.search(out)
    assert not ABS_PATH.search((tmp_path / "d" / "findings.json").read_text(encoding="utf-8"))


def test_demo_exports_deterministic(tmp_path):
    a = demo.write_exports(tmp_path / "a")
    b = demo.write_exports(tmp_path / "b")
    fa = sorted(p.relative_to(a).as_posix() for p in a.rglob("*.json"))
    fb = sorted(p.relative_to(b).as_posix() for p in b.rglob("*.json"))
    assert fa == fb
    for rel in fa:
        assert (a / rel).read_bytes() == (b / rel).read_bytes()


def test_demo_uses_placeholder_accounts(exports):
    text = "".join(p.read_text(encoding="utf-8") for p in sorted(Path(exports).rglob("*.json")))
    accounts = set(re.findall(r"(?<!\d)\d{12}(?!\d)", text)) - {"0" * 12}  # zero KMS key id
    assert accounts <= {demo.OWNER, demo.PARTNER, demo.STRANGER}


def test_checks_command(capsys):
    code, out, _ = run_cli(["checks"], capsys)
    assert code == 0 and "S3L001" in out
    assert "S3L037" in json.loads(run_cli(["checks", "--format", "json"], capsys)[1])


def test_version(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "s3-policy-lint" in capsys.readouterr().out
