"""ACL grantee parsing, Block Public Access combinations and Object Ownership."""

import itertools

import pytest

from s3_policy_lint import acl as ACL
from s3_policy_lint import actions as A
from tests.conftest import ALL_USERS, AUTH_USERS, B, acl, bpa_cfg, ids, run, stmt, tls, wrap

FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


@pytest.mark.parametrize("uri,group", [
    ("http://acs.amazonaws.com/groups/global/AllUsers", "AllUsers"),
    ("https://acs.amazonaws.com/groups/global/AllUsers", "AllUsers"),
    ("http://acs.amazonaws.com/groups/global/AuthenticatedUsers", "AuthenticatedUsers"),
    ("http://acs.amazonaws.com/groups/s3/LogDelivery", "LogDelivery"),
    ("http://acs.amazonaws.com/groups/global/AllUsers/", "AllUsers"),
    ("http://example.com/groups/global/AllUsers", None),
    ("", None),
])
def test_group_uris(uri, group):
    assert ACL.group_of(uri) == group


@pytest.mark.parametrize("perm,cats", [
    ("READ", {A.LIST}),
    ("WRITE", {A.WRITE}),
    ("READ_ACP", {A.READ_ACP}),
    ("WRITE_ACP", {A.WRITE_ACP}),
    ("FULL_CONTROL", {A.LIST, A.WRITE, A.READ_ACP, A.WRITE_ACP}),
])
def test_permission_categories(perm, cats):
    a = ACL.analyze(acl((ALL_USERS, perm)))
    assert a.public_categories() == cats


def test_log_delivery_is_not_public():
    a = ACL.analyze(acl(("http://acs.amazonaws.com/groups/s3/LogDelivery", "WRITE")))
    assert a.public_grants == []


def test_authenticated_users_is_public():
    assert ACL.analyze(acl((AUTH_USERS, "READ"))).public_grants


def test_other_canonical_user():
    a = ACL.analyze(acl(("4" * 64, "READ")))
    assert len(a.other_account_grants) == 1


def test_email_grantee_is_other_account():
    data = acl()
    data["Grants"].append({"Grantee": {"Type": "AmazonCustomerByEmail", "EmailAddress": "x@example.com"},
                           "Permission": "READ"})
    assert ACL.analyze(data).other_account_grants


def test_owner_grant_not_other():
    assert ACL.analyze(acl()).other_account_grants == []


def test_bad_acl_shapes():
    assert ACL.analyze("x").problems
    assert ACL.analyze({"Grants": "x"}).problems
    assert ACL.analyze({"Grants": ["x"]}).problems
    assert ACL.analyze({"Grants": [{"Grantee": {"Type": "Group", "URI": ALL_USERS}, "Permission": "EVERYTHING"}]}).problems


# ---------- every BPA flag combination on a public-policy + public-ACL bucket ----------

PUBLIC_BOTH = {
    "get-bucket-policy": wrap(stmt(Sid="PublicRead"), tls()),
    "get-bucket-acl": acl((ALL_USERS, "READ")),
    "get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}},
}
COMBOS = list(itertools.product([False, True], repeat=4))


def _expect(flags):
    on = dict(zip(FLAGS, flags, strict=True))
    policy_live = not on["RestrictPublicBuckets"]
    acl_live = not on["IgnorePublicAcls"]
    return on, policy_live, acl_live


@pytest.mark.parametrize("flags", COMBOS, ids=lambda f: "".join("1" if x else "0" for x in f))
def test_bucket_level_bpa_combo(flags):
    on, policy_live, acl_live = _expect(flags)
    r = run({**PUBLIC_BOTH, "get-public-access-block": bpa_cfg(**on)})
    exp = r.buckets[0].exposure
    live = {e["source"] for e in exp["effective"]}
    held = {e["source"] for e in exp["blocked_by_bpa"]}
    assert ("policy" in live) is policy_live
    assert ("acl" in live) is acl_live
    assert ("policy" in held) is (not policy_live)
    assert ("acl" in held) is (not acl_live)
    assert exp["state"] == ("public" if (policy_live or acl_live) else "blocked")
    found = ids(r)
    assert ("S3L001" in found) is policy_live
    assert ("S3L005" in found) is acl_live
    assert ("S3L008" in found) is (not (policy_live and acl_live))
    assert ("S3L020" in found) is (not all(flags))


@pytest.mark.parametrize("flags", COMBOS, ids=lambda f: "acct" + "".join("1" if x else "0" for x in f))
def test_account_level_bpa_combo(flags):
    on, policy_live, acl_live = _expect(flags)
    r = run({**PUBLIC_BOTH, "get-public-access-block": bpa_cfg()}, account_bpa=bpa_cfg(**on))
    exp = r.buckets[0].exposure
    live = {e["source"] for e in exp["effective"]}
    assert ("policy" in live) is policy_live
    assert ("acl" in live) is acl_live
    assert any(f.check_id == "S3L021" for f in r.findings) is (not all(flags))


def test_bucket_and_account_are_ored():
    r = run({**PUBLIC_BOTH, "get-public-access-block": bpa_cfg(IgnorePublicAcls=True)},
            account_bpa=bpa_cfg(RestrictPublicBuckets=True))
    assert r.buckets[0].exposure["state"] == "blocked"


def test_bucket_bpa_missing_treated_as_off():
    r = run({**PUBLIC_BOTH, "get-public-access-block": None})
    assert r.buckets[0].exposure["state"] == "public"
    assert r.buckets[0].controls["BPA"]["text"] == "n/c"


def test_bucket_bpa_absent_is_all_off():
    r = run({**PUBLIC_BOTH, "get-public-access-block": {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}})
    assert r.buckets[0].bpa_bucket == dict.fromkeys(FLAGS, False)


def test_block_public_policy_alone_does_not_hide_existing_policy():
    r = run({**PUBLIC_BOTH, "get-public-access-block": bpa_cfg(BlockPublicPolicy=True, BlockPublicAcls=True)})
    assert r.buckets[0].exposure["state"] == "public"


def test_s3l020_low_when_account_covers_everything():
    r = run({"get-public-access-block": bpa_cfg()}, account_bpa=bpa_cfg(**dict.fromkeys(FLAGS, True)))
    f = [x for x in r.findings if x.check_id == "S3L020"][0]
    assert f.severity == "low"


# ---------- Object Ownership ----------

@pytest.mark.parametrize("mode,acl_effect", [
    ("BucketOwnerEnforced", "disabled"),
    ("BucketOwnerPreferred", "live"),
    ("ObjectWriter", "live"),
])
def test_ownership_modes(mode, acl_effect):
    r = run({"get-bucket-acl": acl((ALL_USERS, "READ")), "get-public-access-block": bpa_cfg(),
             "get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": mode}]}}})
    exp = r.buckets[0].exposure
    if acl_effect == "disabled":
        assert exp["disabled_by_ownership"] and not exp["effective"]
        assert exp["state"] == "private"
        assert "S3L005" not in ids(r) and "S3L019" not in ids(r)
    else:
        assert exp["effective"] and "S3L005" in ids(r) and "S3L019" in ids(r)


def test_no_ownership_controls_means_acls_enabled():
    r = run({"get-bucket-ownership-controls": {"Error": {"Code": "OwnershipControlsNotFoundError"}}})
    assert r.buckets[0].ownership == "ObjectWriter"
    assert "S3L019" in ids(r)


def test_ownership_enforced_beats_ignore_public_acls_in_attribution():
    r = run({"get-bucket-acl": acl((ALL_USERS, "READ")),
             "get-public-access-block": bpa_cfg(IgnorePublicAcls=True)})
    exp = r.buckets[0].exposure
    assert exp["disabled_by_ownership"] and not exp["blocked_by_bpa"]


def test_disabled_acl_not_in_would_be_public():
    r = run({"get-bucket-acl": acl((ALL_USERS, "WRITE"))})
    assert r.buckets[0].exposure["would_be_public_if_bpa_off"] == []
    assert B and "S3L006" not in ids(r)
