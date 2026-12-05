"""S3 action catalog and IAM-style wildcard matching.

The catalog is a curated subset of the actions listed in the Service Authorization
Reference for Amazon S3. Each action has a resource type (bucket or object) and an
exposure category used to describe what a grant lets someone do.
"""

from __future__ import annotations

import re
from functools import lru_cache

BUCKET = "bucket"
OBJECT = "object"

READ = "read"  # read object data
LIST = "list"  # list keys, versions, uploads
WRITE = "write"  # create, overwrite, delete objects
READ_ACP = "read_acp"  # read ACLs and policies
WRITE_ACP = "write_acp"  # change ACLs, policy, public access block, ownership
CONFIG_READ = "config_read"  # read bucket configuration
CONFIG_WRITE = "config_write"  # change bucket configuration or delete the bucket
UNKNOWN = "unknown"  # an s3 action this tool does not know

CATEGORY_LABELS = {
    READ: "read objects",
    LIST: "list objects",
    WRITE: "write or delete objects",
    READ_ACP: "read ACLs and policy",
    WRITE_ACP: "change ACLs, policy or access settings",
    CONFIG_READ: "read bucket configuration",
    CONFIG_WRITE: "change bucket configuration",
    UNKNOWN: "unrecognised s3 actions",
}

_SPEC: dict[tuple[str, str], str] = {
    (OBJECT, READ): (
        "GetObject GetObjectVersion GetObjectAttributes GetObjectVersionAttributes GetObjectTagging "
        "GetObjectVersionTagging GetObjectTorrent GetObjectVersionTorrent GetObjectRetention "
        "GetObjectLegalHold GetObjectVersionForReplication"
    ),
    (OBJECT, READ_ACP): "GetObjectAcl GetObjectVersionAcl",
    (OBJECT, WRITE): (
        "PutObject DeleteObject DeleteObjectVersion PutObjectTagging PutObjectVersionTagging "
        "DeleteObjectTagging DeleteObjectVersionTagging PutObjectRetention PutObjectLegalHold "
        "RestoreObject AbortMultipartUpload ReplicateObject ReplicateDelete ReplicateTags "
        "BypassGovernanceRetention ObjectOwnerOverrideToBucketOwner"
    ),
    (OBJECT, WRITE_ACP): "PutObjectAcl PutObjectVersionAcl",
    (OBJECT, LIST): "ListMultipartUploadParts",
    (BUCKET, LIST): "ListBucket ListBucketVersions ListBucketMultipartUploads",
    (BUCKET, READ_ACP): (
        "GetBucketAcl GetBucketPolicy GetBucketPolicyStatus GetBucketPublicAccessBlock "
        "GetBucketOwnershipControls"
    ),
    (BUCKET, CONFIG_READ): (
        "GetBucketLocation GetBucketVersioning GetBucketWebsite GetBucketCORS GetBucketLogging "
        "GetBucketNotification GetBucketTagging GetEncryptionConfiguration GetLifecycleConfiguration "
        "GetReplicationConfiguration GetBucketRequestPayment GetBucketObjectLockConfiguration "
        "GetAccelerateConfiguration GetAnalyticsConfiguration GetInventoryConfiguration "
        "GetMetricsConfiguration GetIntelligentTieringConfiguration"
    ),
    (BUCKET, WRITE_ACP): (
        "PutBucketAcl PutBucketPolicy DeleteBucketPolicy PutBucketPublicAccessBlock "
        "PutBucketOwnershipControls"
    ),
    (BUCKET, CONFIG_WRITE): (
        "PutBucketVersioning PutBucketWebsite DeleteBucketWebsite PutBucketCORS PutBucketLogging "
        "PutBucketNotification PutBucketTagging PutEncryptionConfiguration PutLifecycleConfiguration "
        "PutReplicationConfiguration PutBucketRequestPayment PutBucketObjectLockConfiguration "
        "PutAccelerateConfiguration DeleteBucket PutAnalyticsConfiguration PutInventoryConfiguration "
        "PutMetricsConfiguration PutIntelligentTieringConfiguration"
    ),
}

# canonical name ("s3:GetObject") -> (resource type, category)
ACTIONS: dict[str, tuple[str, str]] = {}
for (_rtype, _cat), _names in _SPEC.items():
    for _n in _names.split():
        ACTIONS["s3:" + _n] = (_rtype, _cat)

ALL_ACTIONS: frozenset[str] = frozenset(ACTIONS)
OBJECT_ACTIONS: frozenset[str] = frozenset(a for a, (r, _) in ACTIONS.items() if r == OBJECT)
BUCKET_ACTIONS: frozenset[str] = frozenset(a for a, (r, _) in ACTIONS.items() if r == BUCKET)


@lru_cache(maxsize=4096)
def glob_regex(pattern: str, ignore_case: bool = True) -> re.Pattern[str]:
    """Translate an IAM glob (`*` any run, `?` one char) to a compiled regex."""
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL if ignore_case else re.DOTALL)


def glob_match(pattern: str, value: str, ignore_case: bool = True) -> bool:
    return glob_regex(pattern, ignore_case).fullmatch(value) is not None


def has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def match_action(pattern: str, action: str) -> bool:
    """Action names are case-insensitive in IAM."""
    return glob_match(pattern.strip(), action, ignore_case=True)


def expand(patterns: list[str], negate: bool = False) -> tuple[set[str], list[str]]:
    """Return (catalog actions covered, unrecognised s3 action names).

    With negate=True this is a NotAction list: every catalog action that matches none
    of the patterns. Unrecognised names only come from literal `s3:` actions the
    catalog does not hold (AWS treats a public grant on such an action as public).
    """
    matched: set[str] = set()
    unknown: list[str] = []
    for p in patterns:
        hits = {a for a in ALL_ACTIONS if match_action(p, a)}
        matched |= hits
        if not hits and not negate and p.lower().startswith("s3:") and not has_wildcard(p):
            unknown.append(p)
    if negate:
        return set(ALL_ACTIONS - matched), []
    return matched, sorted(set(unknown))


def categories(actions: set[str]) -> set[str]:
    return {ACTIONS[a][1] for a in actions if a in ACTIONS}


def resource_type(action: str) -> str | None:
    entry = ACTIONS.get(action)
    return entry[0] if entry else None


def canonical(action: str) -> str | None:
    """Catalog spelling of an action name, or None."""
    low = action.lower()
    for a in ACTIONS:
        if a.lower() == low:
            return a
    return None


def summarize(actions: set[str], unknown: list[str] | None = None) -> str:
    """Plain-English summary like 'read objects, list objects (5 actions)'."""
    cats = categories(actions)
    if unknown:
        cats.add(UNKNOWN)
    if not cats:
        return "no S3 actions"
    if actions >= ALL_ACTIONS:
        return "every S3 action"
    order = [READ, LIST, WRITE, READ_ACP, WRITE_ACP, CONFIG_READ, CONFIG_WRITE, UNKNOWN]
    parts = [CATEGORY_LABELS[c] for c in order if c in cats]
    n = len(actions) + len(unknown or [])
    return f"{', '.join(parts)} ({n} action{'s' if n != 1 else ''})"
