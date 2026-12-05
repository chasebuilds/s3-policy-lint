"""Synthetic demo exports. Every bucket name, account id and canonical id here is fake
(AWS documentation placeholder style). Nothing is read from or sent to AWS."""

from __future__ import annotations

import copy
import json
from pathlib import Path

OWNER = "111122223333"
PARTNER = "444455556666"  # trusted in the demo run
STRANGER = "777788889999"  # not trusted
OWNER_CANON = "1111" * 16
OTHER_CANON = "4444" * 16
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"
TRUSTED = [PARTNER]


def err(code: str) -> dict:
    return {"Error": {"Code": code, "Message": "synthetic: configuration does not exist"}}


def tls_deny(bucket: str) -> dict:
    return {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


def policy(*statements: dict) -> dict:
    return {"Policy": json.dumps({"Version": "2012-10-17", "Statement": list(statements)})}


def acl(*grants: tuple[str, str]) -> dict:
    out = [{"Grantee": {"Type": "CanonicalUser", "ID": OWNER_CANON, "DisplayName": "example-owner"},
            "Permission": "FULL_CONTROL"}]
    for who, perm in grants:
        if who.startswith("http"):
            out.append({"Grantee": {"Type": "Group", "URI": who}, "Permission": perm})
        else:
            out.append({"Grantee": {"Type": "CanonicalUser", "ID": who}, "Permission": perm})
    return {"Owner": {"DisplayName": "example-owner", "ID": OWNER_CANON}, "Grants": out}


def bpa(on: bool = True, **flags: bool) -> dict:
    cfg = {f: on for f in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    cfg.update(flags)
    return {"PublicAccessBlockConfiguration": cfg}


def ownership(mode: str = "BucketOwnerEnforced") -> dict:
    return {"OwnershipControls": {"Rules": [{"ObjectOwnership": mode}]}}


def sse_s3() -> dict:
    return {"ServerSideEncryptionConfiguration": {"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": False}]}}


def sse_kms(bucket_key: bool = True) -> dict:
    return {"ServerSideEncryptionConfiguration": {"Rules": [
        {"ApplyServerSideEncryptionByDefault": {
            "SSEAlgorithm": "aws:kms",
            "KMSMasterKeyID": f"arn:aws:kms:us-east-1:{OWNER}:key/00000000-0000-0000-0000-000000000000"},
         "BucketKeyEnabled": bucket_key}]}}


def base(bucket: str) -> dict:
    """A well-configured bucket; each demo case overrides parts of it."""
    return {
        "get-bucket-policy": policy(tls_deny(bucket)),
        "get-bucket-acl": acl(),
        "get-public-access-block": bpa(),
        "get-bucket-ownership-controls": ownership(),
        "get-bucket-encryption": sse_s3(),
        "get-bucket-versioning": {"Status": "Enabled", "MFADelete": "Disabled"},
        "get-bucket-logging": {"LoggingEnabled": {"TargetBucket": "example-corp-access-logs",
                                                  "TargetPrefix": f"{bucket}/"}},
        "get-bucket-website": err("NoSuchWebsiteConfiguration"),
        "get-bucket-cors": err("NoSuchCORSConfiguration"),
        "get-bucket-lifecycle-configuration": {"Rules": [{"ID": "expire-old-versions", "Status": "Enabled",
                                                          "Filter": {},
                                                          "NoncurrentVersionExpiration": {"NoncurrentDays": 90}}]},
        "get-bucket-replication": err("ReplicationConfigurationNotFoundError"),
        "get-bucket-tagging": {"TagSet": [{"Key": "team", "Value": "example"}]},
    }


def public_read(bucket: str, sid: str = "PublicRead", **extra: object) -> dict:
    s = {"Sid": sid, "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{bucket}/*"}
    s.update(extra)
    return s


def build() -> dict[str, dict]:
    b: dict[str, dict] = {}

    n = "example-corp-website"
    b[n] = base(n)
    b[n].update({
        "get-bucket-policy": policy(public_read(n), tls_deny(n)),
        "get-public-access-block": bpa(False),
        "get-bucket-website": {"IndexDocument": {"Suffix": "index.html"}, "ErrorDocument": {"Key": "404.html"}},
        "get-bucket-policy-status": {"PolicyStatus": {"IsPublic": True}},
    })

    n = "example-corp-legacy-assets"
    b[n] = base(n)
    b[n].update({
        "get-bucket-acl": acl((ALL_USERS, "READ"), (AUTH_USERS, "READ_ACP")),
        "get-public-access-block": bpa(False, BlockPublicAcls=True, IgnorePublicAcls=True),
        "get-bucket-ownership-controls": ownership("ObjectWriter"),
    })

    n = "example-corp-uploads-open"
    b[n] = base(n)
    b[n].update({
        "get-bucket-acl": acl((ALL_USERS, "WRITE"), (ALL_USERS, "READ")),
        "get-public-access-block": err("NoSuchPublicAccessBlockConfiguration"),
        "get-bucket-ownership-controls": err("OwnershipControlsNotFoundError"),
        "get-bucket-versioning": {},
    })

    n = "example-corp-partner-share"
    b[n] = base(n)
    b[n].update({"get-bucket-policy": policy(
        {"Sid": "PartnerRead", "Effect": "Allow",
         "Principal": {"AWS": [f"arn:aws:iam::{PARTNER}:root", f"arn:aws:iam::{STRANGER}:role/example-reader"]},
         "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{n}", f"arn:aws:s3:::{n}/*"]},
        tls_deny(n))})

    n = "example-corp-hotlink-assets"
    b[n] = base(n)
    b[n].update({"get-bucket-policy": policy(
        public_read(n, "AllowFromOurSite", Condition={"StringLike": {"aws:Referer": ["https://www.example.com/*"]}}),
        tls_deny(n)), "get-public-access-block": bpa(False)})

    n = "example-corp-vpce-data"
    b[n] = base(n)
    b[n].update({
        "get-bucket-policy": policy(
            public_read(n, "OnlyFromVpcEndpoint", Action=["s3:GetObject", "s3:PutObject"],
                        Condition={"StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}),
            tls_deny(n)),
        "get-bucket-encryption": sse_kms(True),
        "get-bucket-policy-status": {"PolicyStatus": {"IsPublic": False}},
    })

    n = "example-corp-reports"
    b[n] = base(n)
    b[n].update({
        "get-bucket-policy": policy(public_read(
            n, "ReadIfFromEndpoint", Condition={"StringEqualsIfExists": {"aws:SourceVpce": "vpce-0f0e0d0c"}})),
        "get-public-access-block": bpa(False),
        "get-bucket-versioning": {"Status": "Suspended", "MFADelete": "Disabled"},
    })

    n = "example-corp-finance-kms"
    b[n] = base(n)
    b[n].update({"get-bucket-encryption": sse_kms(False),
                 "get-bucket-versioning": {"Status": "Enabled", "MFADelete": "Enabled"}})

    n = "example-corp-noenc-scratch"
    b[n] = base(n)
    b[n].update({
        "get-bucket-policy": err("NoSuchBucketPolicy"),
        "get-bucket-encryption": err("ServerSideEncryptionConfigurationNotFoundError"),
        "get-bucket-logging": {},
        "get-bucket-versioning": {},
    })

    n = "example-corp-access-logs"
    b[n] = base(n)
    b[n].update({
        "get-bucket-policy": policy(
            {"Sid": "S3ServerAccessLogs", "Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{n}/*"},
            tls_deny(n)),
        "get-bucket-logging": {},
        "get-bucket-lifecycle-configuration": err("NoSuchLifecycleConfiguration"),
        "get-bucket-tagging": {"TagSet": [{"Key": "purpose", "Value": "logs"}]},
    })

    n = "example-corp-cors-app"
    b[n] = base(n)
    b[n].update({"get-bucket-cors": {"CORSRules": [
        {"AllowedOrigins": ["*"], "AllowedMethods": ["GET", "PUT", "POST"], "AllowedHeaders": ["*"]},
        {"AllowedOrigins": ["https://app.example.com"], "AllowedMethods": ["DELETE"]}]}})

    n = "example-corp-replica-source"
    b[n] = base(n)
    b[n].update({"get-bucket-replication": {"ReplicationConfiguration": {
        "Role": f"arn:aws:iam::{OWNER}:role/example-replication",
        "Rules": [
            {"ID": "to-dr", "Status": "Enabled", "Priority": 1, "Filter": {},
             "Destination": {"Bucket": "arn:aws:s3:::example-dr-replica", "Account": STRANGER}},
            {"ID": "to-partner", "Status": "Enabled", "Priority": 2, "Filter": {"Prefix": "shared/"},
             "Destination": {"Bucket": "arn:aws:s3:::example-partner-replica", "Account": PARTNER}}]}}})

    n = "example-corp-broken-policy"
    b[n] = base(n)
    b[n]["get-bucket-policy"] = {"Policy": '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",'}

    n = "example-corp-hygiene"
    b[n] = base(n)
    b[n].update({"get-bucket-policy": policy(
        {"Sid": "ReadObjects", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OWNER}:role/example-app"},
         "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{n}"},
        {"Sid": "ReadObjects", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{n}/*"},
        {"Sid": "DenyAllReads", "Effect": "Deny", "Principal": "*", "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{n}/*"},
        tls_deny(n)), "get-public-access-block": bpa(False)})

    n = "example-corp-notprincipal"
    b[n] = base(n)
    b[n].update({"get-bucket-policy": policy(
        {"Sid": "EveryoneButAuditor", "Effect": "Allow",
         "NotPrincipal": {"AWS": f"arn:aws:iam::{OWNER}:user/example-auditor"},
         "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{n}"},
        tls_deny(n)), "get-public-access-block": bpa(False)})

    n = "example-corp-rpb-blocked"
    b[n] = base(n)
    b[n].update({"get-bucket-policy": policy(
        public_read(n, "OldPublicRead", Action=["s3:GetObject", "s3:ListBucket"],
                    Resource=[f"arn:aws:s3:::{n}", f"arn:aws:s3:::{n}/*"]),
        tls_deny(n)), "get-public-access-block": bpa(False, RestrictPublicBuckets=True, BlockPublicPolicy=True)})

    n = "example-corp-org-share"
    b[n] = base(n)
    b[n].update({"get-bucket-policy": policy(
        public_read(n, "OrgOnly", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-exampleorgid"}}),
        public_read(n, "AllValuesOrg", Action="s3:ListBucket", Resource=f"arn:aws:s3:::{n}",
                    Condition={"ForAllValues:StringEquals": {"aws:PrincipalOrgID": ["o-exampleorgid"]}}),
        tls_deny(n))})

    n = "example-corp-partial-export"
    full = base(n)
    b[n] = {k: full[k] for k in ("get-bucket-policy", "get-bucket-acl")}
    return b


COMBINED = ("example-corp-finance-kms", "example-corp-cors-app")


def account_files() -> dict[str, dict]:
    return {
        "get-public-access-block": bpa(False, BlockPublicAcls=True),
        "get-caller-identity": {"UserId": "AIDAEXAMPLEUSERID0000", "Account": OWNER,
                                "Arn": f"arn:aws:iam::{OWNER}:user/example-auditor"},
    }


def _dump(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def write_exports(out: str | Path) -> Path:
    """Write the demo exports (both layouts) under `out`. Returns the directory."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for name, files in sorted(build().items()):
        if name in COMBINED:
            _dump(out / f"{name}.json", copy.deepcopy(files))
            continue
        d = out / name
        d.mkdir(exist_ok=True)
        for cmd, data in sorted(files.items()):
            _dump(d / f"{cmd}.json", data)
    adir = out / "_account"
    adir.mkdir(exist_ok=True)
    for cmd, data in account_files().items():
        _dump(adir / f"{cmd}.json", data)
    return out
