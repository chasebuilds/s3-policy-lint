import json

import pytest

from s3_policy_lint import loader as L
from s3_policy_lint.profile import Profile
from s3_policy_lint.scan import scan_exports

OWNER = "111122223333"
PARTNER = "444455556666"
STRANGER = "777788889999"
B = "example-bucket"
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"


def stmt(effect="Allow", principal="*", action="s3:GetObject", resource=None, **extra):
    s = {"Effect": effect, "Principal": principal, "Action": action,
         "Resource": resource if resource is not None else f"arn:aws:s3:::{B}/*"}
    s.update(extra)
    return s


def wrap(*statements):
    return {"Policy": json.dumps({"Version": "2012-10-17", "Statement": list(statements)})}


def tls(bucket=B):
    return stmt("Deny", "*", "s3:*", [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                Sid="TLS", Condition={"Bool": {"aws:SecureTransport": "false"}})


def bpa_cfg(**flags):
    cfg = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), False)
    cfg.update(flags)
    return {"PublicAccessBlockConfiguration": cfg}


def acl(*grants):
    g = [{"Grantee": {"Type": "CanonicalUser", "ID": "1" * 64}, "Permission": "FULL_CONTROL"}]
    for uri, perm in grants:
        if uri.startswith("http"):
            g.append({"Grantee": {"Type": "Group", "URI": uri}, "Permission": perm})
        else:
            g.append({"Grantee": {"Type": "CanonicalUser", "ID": uri}, "Permission": perm})
    return {"Owner": {"ID": "1" * 64}, "Grants": g}


def err(code="NotConfigured"):
    return {"Error": {"Code": code}}


def good_bucket(name=B):
    return {
        "get-bucket-policy": wrap(tls(name)),
        "get-bucket-acl": acl(),
        "get-public-access-block": bpa_cfg(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True,
                                           RestrictPublicBuckets=True),
        "get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}},
        "get-bucket-encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}},
        "get-bucket-versioning": {"Status": "Enabled"},
        "get-bucket-logging": {"LoggingEnabled": {"TargetBucket": "example-logs", "TargetPrefix": "x/"}},
        "get-bucket-website": err("NoSuchWebsiteConfiguration"),
        "get-bucket-cors": err("NoSuchCORSConfiguration"),
        "get-bucket-lifecycle-configuration": {"Rules": [{"ID": "r"}]},
        "get-bucket-replication": err("ReplicationConfigurationNotFoundError"),
    }


def run(files=None, account_bpa=None, name=B, profile=None, account_id=OWNER, extra_buckets=None):
    """Scan in memory. `files` maps command -> output (or None to drop it)."""
    data = good_bucket(name)
    for k, v in (files or {}).items():
        if v is None:
            data.pop(k, None)
        else:
            data[k] = v
    buckets = [L.BucketExport(name, {k: L.classify(v) for k, v in data.items()})]
    for n, f in (extra_buckets or {}).items():
        buckets.append(L.BucketExport(n, {k: L.classify(v) for k, v in f.items()}))
    acct = L.AccountExport()
    if account_bpa is not None:
        acct.files["get-public-access-block"] = L.classify(account_bpa)
    return scan_exports(buckets, acct, profile or Profile(), account_id=account_id)


def ids(result, bucket=B):
    return sorted({f.check_id for f in result.findings if f.bucket == bucket})


@pytest.fixture
def scan():
    return run
