import pytest

from s3_policy_lint import actions as A


@pytest.mark.parametrize("pattern,action,expected", [
    ("s3:GetObject", "s3:GetObject", True),
    ("s3:getobject", "s3:GetObject", True),
    ("S3:GETOBJECT", "s3:GetObject", True),
    ("s3:Get*", "s3:GetObject", True),
    ("s3:Get*", "s3:GetBucketAcl", True),
    ("s3:Get*", "s3:PutObject", False),
    ("s3:*", "s3:DeleteBucket", True),
    ("*", "s3:PutBucketPolicy", True),
    ("s3:*Object", "s3:GetObject", True),
    ("s3:*Object", "s3:PutObject", True),
    ("s3:*Object", "s3:GetObjectAcl", False),
    ("s3:*Acl", "s3:PutBucketAcl", True),
    ("s3:Put*Acl", "s3:PutObjectVersionAcl", True),
    ("s3:GetObjec?", "s3:GetObject", True),
    ("s3:GetObjec?", "s3:GetObjects", False),
    ("s3:List*", "s3:ListBucket", True),
    ("s3:List*", "s3:ListBucketVersions", True),
    ("s3:ListBucket", "s3:ListBucketVersions", False),
    ("s3express:*", "s3:GetObject", False),
    ("kms:*", "s3:GetObject", False),
    ("s3:Delete*", "s3:DeleteObjectVersion", True),
    ("s3:?etObject", "s3:GetObject", True),
    ("s3:**", "s3:GetObject", True),
    ("s3:GetObject ", "s3:GetObject", True),
])
def test_match_action(pattern, action, expected):
    assert A.match_action(pattern, action) is expected


def test_expand_get_star_only_gets():
    acts, unknown = A.expand(["s3:Get*"])
    assert acts and all(a.startswith("s3:Get") for a in acts)
    assert unknown == []


def test_expand_star_is_all():
    assert A.expand(["*"])[0] == set(A.ALL_ACTIONS)
    assert A.expand(["s3:*"])[0] == set(A.ALL_ACTIONS)


def test_not_action_is_complement():
    acts, _ = A.expand(["s3:Get*"], negate=True)
    assert "s3:PutObject" in acts
    assert "s3:GetObject" not in acts
    assert acts | A.expand(["s3:Get*"])[0] == set(A.ALL_ACTIONS)


def test_unknown_literal_action_is_reported():
    acts, unknown = A.expand(["s3:NotASupportedAction"])
    assert acts == set()
    assert unknown == ["s3:NotASupportedAction"]


def test_unknown_wildcard_is_not_reported():
    assert A.expand(["s3:Zz*"]) == (set(), [])


def test_other_service_ignored():
    assert A.expand(["sqs:SendMessage"]) == (set(), [])


@pytest.mark.parametrize("action,rtype,cat", [
    ("s3:GetObject", A.OBJECT, A.READ),
    ("s3:PutObject", A.OBJECT, A.WRITE),
    ("s3:DeleteObject", A.OBJECT, A.WRITE),
    ("s3:PutObjectAcl", A.OBJECT, A.WRITE_ACP),
    ("s3:GetObjectAcl", A.OBJECT, A.READ_ACP),
    ("s3:ListBucket", A.BUCKET, A.LIST),
    ("s3:PutBucketPolicy", A.BUCKET, A.WRITE_ACP),
    ("s3:GetBucketPolicy", A.BUCKET, A.READ_ACP),
    ("s3:DeleteBucket", A.BUCKET, A.CONFIG_WRITE),
    ("s3:GetBucketLocation", A.BUCKET, A.CONFIG_READ),
])
def test_catalog_entries(action, rtype, cat):
    assert A.ACTIONS[action] == (rtype, cat)


def test_canonical_lookup():
    assert A.canonical("S3:GETOBJECT") == "s3:GetObject"
    assert A.canonical("s3:Nope") is None


def test_summarize():
    assert A.summarize(set()) == "no S3 actions"
    assert A.summarize(set(A.ALL_ACTIONS)) == "every S3 action"
    assert A.summarize({"s3:GetObject"}) == "read objects (1 action)"
    assert "unrecognised" in A.summarize(set(), ["s3:X"])


def test_glob_regex_escapes_specials():
    assert A.glob_match("arn:aws:s3:::a.b/*", "arn:aws:s3:::a.b/k")
    assert not A.glob_match("arn:aws:s3:::a.b/*", "arn:aws:s3:::axb/k")


def test_bucket_and_object_sets_partition():
    assert A.BUCKET_ACTIONS | A.OBJECT_ACTIONS == A.ALL_ACTIONS
    assert not A.BUCKET_ACTIONS & A.OBJECT_ACTIONS
