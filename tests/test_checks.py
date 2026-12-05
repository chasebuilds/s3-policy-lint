"""Each check: one case that fires, one that does not."""

import pytest

from s3_policy_lint.profile import Profile
from s3_policy_lint.scan import CHECKS
from tests.conftest import (
    ALL_USERS,
    AUTH_USERS,
    OWNER,
    PARTNER,
    STRANGER,
    B,
    acl,
    bpa_cfg,
    err,
    ids,
    run,
    stmt,
    tls,
    wrap,
)

OPEN = {"get-public-access-block": bpa_cfg()}
BOTH = [f"arn:aws:s3:::{B}", f"arn:aws:s3:::{B}/*"]


def test_good_bucket_is_clean():
    assert ids(run()) == []


CASES = [
    # (check, files that fire it, files that do not)
    ("S3L001", {**OPEN, "get-bucket-policy": wrap(stmt(), tls())},
     {**OPEN, "get-bucket-policy": wrap(stmt(Condition={"StringEquals": {"aws:SourceVpce": "vpce-1"}}), tls())}),
    ("S3L002", {**OPEN, "get-bucket-policy": wrap(stmt(action="s3:ListBucket", resource=f"arn:aws:s3:::{B}"), tls())},
     {**OPEN, "get-bucket-policy": wrap(stmt(), tls())}),
    ("S3L003", {**OPEN, "get-bucket-policy": wrap(stmt(action="s3:PutObject"), tls())},
     {**OPEN, "get-bucket-policy": wrap(stmt(principal={"AWS": OWNER}, action="s3:PutObject"), tls())}),
    ("S3L004", {**OPEN, "get-bucket-policy": wrap(stmt(action="s3:PutBucketPolicy", resource=f"arn:aws:s3:::{B}"), tls())},
     {**OPEN, "get-bucket-policy": wrap(stmt(action="s3:GetBucketPolicy", resource=f"arn:aws:s3:::{B}"), tls())}),
    ("S3L005", {**OPEN, "get-bucket-acl": acl((ALL_USERS, "READ")),
                "get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}}},
     {**OPEN, "get-bucket-acl": acl((ALL_USERS, "READ"))}),
    ("S3L006", {**OPEN, "get-bucket-acl": acl((AUTH_USERS, "FULL_CONTROL")),
                "get-bucket-ownership-controls": err("OwnershipControlsNotFoundError")},
     {**OPEN, "get-bucket-acl": acl((AUTH_USERS, "READ")),
      "get-bucket-ownership-controls": err("OwnershipControlsNotFoundError")}),
    ("S3L007", {**OPEN, "get-bucket-policy": wrap(stmt(action="s3:GetBucketAcl", resource=f"arn:aws:s3:::{B}"), tls())},
     {**OPEN, "get-bucket-policy": wrap(stmt(), tls())}),
    ("S3L008", {"get-public-access-block": bpa_cfg(RestrictPublicBuckets=True), "get-bucket-policy": wrap(stmt(), tls())},
     {"get-public-access-block": bpa_cfg(RestrictPublicBuckets=True)}),
    ("S3L009", {"get-bucket-policy": wrap(stmt(principal={"AWS": STRANGER}), tls())},
     {"get-bucket-policy": wrap(stmt(principal={"AWS": OWNER}), tls())}),
    ("S3L010", {**OPEN, "get-bucket-policy": wrap(stmt(Condition={"StringLike": {"aws:UserAgent": "Bot*"}}), tls())},
     {**OPEN, "get-bucket-policy": wrap(stmt(Condition={"StringLike": {"aws:UserAgent": "Bot*"},
                                                        "StringEquals": {"aws:SourceVpce": "vpce-1"}}), tls())}),
    ("S3L011", {"get-bucket-policy": wrap(stmt(principal={"AWS": OWNER}))}, {}),
    ("S3L012", {"get-bucket-encryption": err("ServerSideEncryptionConfigurationNotFoundError")}, {}),
    ("S3L013", {"get-bucket-encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": False}]}}},
     {"get-bucket-encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
         {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]}}}),
    ("S3L014", {"get-bucket-versioning": {}}, {}),
    ("S3L016", {"get-bucket-logging": {}}, {}),
    ("S3L017", {"get-bucket-website": {"IndexDocument": {"Suffix": "index.html"}}}, {}),
    ("S3L018", {"get-bucket-cors": {"CORSRules": [{"AllowedOrigins": ["*"], "AllowedMethods": ["PUT"]}]}},
     {"get-bucket-cors": {"CORSRules": [{"AllowedOrigins": ["*"], "AllowedMethods": ["GET"]}]}}),
    ("S3L019", {"get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]}}},
     {}),
    ("S3L020", {"get-public-access-block": bpa_cfg(BlockPublicAcls=True)}, {}),
    ("S3L022", {"get-bucket-replication": {"ReplicationConfiguration": {"Rules": [
        {"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::example-dest", "Account": STRANGER}}]}}},
     {"get-bucket-replication": {"ReplicationConfiguration": {"Rules": [
         {"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::example-dest", "Account": OWNER}}]}}}),
    ("S3L024", {"get-bucket-acl": acl(("4" * 64, "READ")),
                "get-bucket-ownership-controls": err("OwnershipControlsNotFoundError")},
     {"get-bucket-acl": acl(("4" * 64, "READ"))}),
    ("S3L025", {"get-bucket-policy": wrap(stmt(principal={"Service": "logging.s3.amazonaws.com"}, action="s3:PutObject"), tls())},
     {"get-bucket-policy": wrap(stmt(principal={"Service": "logging.s3.amazonaws.com"}, action="s3:PutObject",
                                     Condition={"StringEquals": {"aws:SourceAccount": OWNER}}), tls())}),
    ("S3L030", {"get-bucket-policy": {"Policy": "{broken"}}, {}),
    ("S3L031", {"get-bucket-policy": wrap(stmt(principal={"AWS": OWNER}, Sid="X"), tls() | {"Sid": "X"})}, {}),
    ("S3L032", {"get-bucket-policy": wrap(stmt(principal={"AWS": OWNER}, resource=f"arn:aws:s3:::{B}"), tls())}, {}),
    ("S3L033", {"get-bucket-policy": wrap({"Effect": "Allow", "NotPrincipal": {"AWS": OWNER}, "Action": "s3:GetObject",
                                          "Resource": f"arn:aws:s3:::{B}/*"}, tls())}, {}),
    ("S3L034", {"get-bucket-policy": wrap(stmt(), stmt("Deny"), tls())}, {}),
    ("S3L035", {"get-bucket-policy-status": {"PolicyStatus": {"IsPublic": True}}},
     {"get-bucket-policy-status": {"PolicyStatus": {"IsPublic": False}}}),
    ("S3L036", {"get-bucket-policy": wrap({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}, tls())}, {}),
]


@pytest.mark.parametrize("cid,fire,quiet", CASES, ids=[c[0] for c in CASES])
def test_check_fires(cid, fire, quiet):
    assert cid in ids(run(fire))


@pytest.mark.parametrize("cid,fire,quiet", CASES, ids=[c[0] for c in CASES])
def test_check_quiet(cid, fire, quiet):
    assert cid not in ids(run(quiet))


def test_s3l012_sse_s3_with_kms_required():
    assert "S3L012" in ids(run(profile=Profile(require_kms=True)))
    assert "S3L012" not in ids(run(profile=Profile(require_kms=False)))


def test_s3l015_mfa_delete():
    assert "S3L015" in ids(run(profile=Profile(require_mfa_delete=True)))
    assert "S3L015" not in ids(run({"get-bucket-versioning": {"Status": "Enabled", "MFADelete": "Enabled"}},
                                   profile=Profile(require_mfa_delete=True)))
    assert "S3L015" not in ids(run())


def test_s3l014_disabled_by_profile():
    assert "S3L014" not in ids(run({"get-bucket-versioning": {}}, profile=Profile(require_versioning=False)))


def test_s3l016_disabled_by_profile():
    assert "S3L016" not in ids(run({"get-bucket-logging": {}}, profile=Profile(require_logging=False)))


def test_s3l016_skipped_for_log_bucket():
    r = run({"get-bucket-logging": {}}, name="example-access-logs")
    assert "S3L016" not in ids(r, "example-access-logs")


def test_s3l011_partial_deny_reported():
    s = tls()
    s["Resource"] = f"arn:aws:s3:::{B}/*"
    r = run({"get-bucket-policy": wrap(s)})
    f = [x for x in r.findings if x.check_id == "S3L011"][0]
    assert "does not cover" in f.evidence


def test_s3l011_no_policy():
    r = run({"get-bucket-policy": err("NoSuchBucketPolicy")})
    assert [x.evidence for x in r.findings if x.check_id == "S3L011"] == ["no bucket policy"]


def test_s3l011_off_by_profile():
    assert "S3L011" not in ids(run({"get-bucket-policy": err("NoSuchBucketPolicy")},
                                   profile=Profile(require_tls_deny=False)))


def test_s3l011_skipped_when_policy_not_collected():
    assert "S3L011" not in ids(run({"get-bucket-policy": None}))


def test_s3l009_trusted_account_quiet():
    r = run({"get-bucket-policy": wrap(stmt(principal={"AWS": PARTNER}), tls())},
            profile=Profile(trusted_accounts=[PARTNER]))
    assert "S3L009" not in ids(r)


def test_s3l009_note_when_rpb_blocks():
    r = run({"get-bucket-policy": wrap(stmt(principal={"AWS": STRANGER}), stmt(), tls())})
    f = [x for x in r.findings if x.check_id == "S3L009"][0]
    assert "RestrictPublicBuckets" in f.evidence


def test_s3l022_trusted_is_info():
    r = run({"get-bucket-replication": {"ReplicationConfiguration": {"Rules": [
        {"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::d", "Account": PARTNER}}]}}},
        profile=Profile(trusted_accounts=[PARTNER]))
    assert [f.severity for f in r.findings if f.check_id == "S3L022"] == ["info"]


def test_s3l022_disabled_rule_ignored():
    r = run({"get-bucket-replication": {"ReplicationConfiguration": {"Rules": [
        {"Status": "Disabled", "Destination": {"Bucket": "arn:aws:s3:::d", "Account": STRANGER}}]}}})
    assert "S3L022" not in ids(r)


def test_s3l023_log_bucket_by_name():
    r = run({"get-bucket-lifecycle-configuration": err("NoSuchLifecycleConfiguration")}, name="example-corp-logs")
    assert "S3L023" in ids(r, "example-corp-logs")


def test_s3l023_log_bucket_by_tag():
    r = run({"get-bucket-lifecycle-configuration": err("NoSuchLifecycleConfiguration"),
             "get-bucket-tagging": {"TagSet": [{"Key": "purpose", "Value": "audit"}]}})
    assert "S3L023" in ids(r)


def test_s3l023_not_log_bucket():
    assert "S3L023" not in ids(run({"get-bucket-lifecycle-configuration": err("NoSuchLifecycleConfiguration")}))


def test_s3l023_name_token_not_substring():
    r = run({"get-bucket-lifecycle-configuration": err("NoSuchLifecycleConfiguration")}, name="example-catalog")
    assert "S3L023" not in ids(r, "example-catalog")


def test_s3l021_account_level():
    r = run(account_bpa=bpa_cfg(BlockPublicAcls=True))
    assert any(f.check_id == "S3L021" and f.bucket == "(account)" for f in r.findings)
    r2 = run(account_bpa=bpa_cfg(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True,
                                 RestrictPublicBuckets=True))
    assert not any(f.check_id == "S3L021" for f in r2.findings)


def test_s3l037_invalid_export_file():
    from s3_policy_lint import loader as L
    from s3_policy_lint.scan import scan_exports
    b = L.BucketExport(B, {"get-bucket-cors": L.parse_text("{nope")})
    r = scan_exports([b], L.AccountExport(), Profile(), OWNER)
    assert "S3L037" in ids(r)


def test_intended_public_downgrades_read_not_write():
    files = {**OPEN, "get-bucket-policy": wrap(stmt(action=["s3:GetObject", "s3:PutObject"]), tls())}
    r = run(files, profile=Profile(intended_public=[B]))
    sev = {f.check_id: f.severity for f in r.findings}
    assert sev["S3L001"] == "info" and sev["S3L003"] == "critical"


def test_disabled_check_and_severity_override():
    r = run({"get-bucket-versioning": {}, "get-bucket-logging": {}},
            profile=Profile(disabled=["S3L016"], severity={"S3L014": "low"}))
    assert "S3L016" not in ids(r)
    assert [f.severity for f in r.findings if f.check_id == "S3L014"] == ["low"]


def test_findings_have_title_and_fix():
    r = run({"get-bucket-versioning": {}})
    for f in r.findings:
        assert f.title == CHECKS[f.check_id][0] and f.fix


def test_every_check_documented_in_readme():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    for cid in CHECKS:
        assert cid in text, cid


def test_findings_sorted_by_severity():
    r = run({**OPEN, "get-bucket-policy": wrap(stmt(action="s3:PutObject")), "get-bucket-logging": {}})
    ranks = ["critical", "high", "medium", "low", "info"]
    order = [ranks.index(f.severity) for f in r.findings]
    assert order == sorted(order)


def test_not_collected_is_not_a_failure():
    from s3_policy_lint import loader as L
    from s3_policy_lint.scan import scan_exports
    r = scan_exports([L.BucketExport(B, {})], L.AccountExport(), Profile(), OWNER)
    assert r.findings == []
    assert r.buckets[0].exposure["state"] == "private"
    assert all(c["text"] == "n/c" for k, c in r.buckets[0].controls.items() if k != "Exposure")
