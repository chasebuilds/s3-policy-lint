"""The narrowing table: every key and operator rule in conditions.py."""

import pytest

from s3_policy_lint import conditions as C

NARROW_CASES = [
    # (operator, key, value, narrowing)
    ("StringEquals", "aws:SourceVpce", "vpce-1a2b3c4d", True),
    ("StringEquals", "aws:SourceVpc", "vpc-91237329", True),
    ("StringEquals", "aws:SourceAccount", "111122223333", True),
    ("StringEquals", "aws:SourceOwner", "111122223333", True),
    ("ArnEquals", "aws:SourceArn", "arn:aws:cloudfront::111122223333:distribution/EXAMPLE", True),
    ("ArnLike", "aws:SourceArn", "arn:aws:cloudfront::111122223333:distribution/EXAMPLE", True),
    ("StringEquals", "aws:SourceArn", "arn:aws:sns:us-east-1:111122223333:t", True),
    ("StringEquals", "aws:PrincipalOrgID", "o-exampleorgid", True),
    ("StringEquals", "aws:PrincipalAccount", "444455556666", True),
    ("ArnEquals", "aws:PrincipalArn", "arn:aws:iam::444455556666:role/r", True),
    ("StringEquals", "s3:DataAccessPointAccount", "111122223333", True),
    ("StringEquals", "s3:DataAccessPointArn", "arn:aws:s3:us-west-2:111122223333:accesspoint/ap1", True),
    ("StringLike", "s3:DataAccessPointArn", "arn:aws:s3:us-west-2:111122223333:accesspoint/*", True),
    ("StringLike", "s3:DataAccessPointArn", "arn:aws:s3:us-west-2:*:accesspoint/*", False),
    ("StringEquals", "aws:userid", "AIDAEXAMPLE", True),
    ("StringLike", "aws:userid", "AROAEXAMPLE:*", True),
    ("StringLike", "aws:userid", "*:session", False),
    ("StringEqualsIgnoreCase", "aws:SourceVpce", "VPCE-1A2B3C4D", True),
    ("IpAddress", "aws:SourceIp", "203.0.113.0/24", True),
    ("IpAddress", "aws:SourceIp", "203.0.113.7", True),
    ("IpAddress", "aws:SourceIp", "10.0.0.0/8", True),
    ("IpAddress", "aws:SourceIp", "2001:db8::/32", True),
    ("IpAddress", "aws:SourceIp", "0.0.0.0/0", False),
    ("IpAddress", "aws:SourceIp", "0.0.0.0/1", False),
    ("IpAddress", "aws:SourceIp", "2001:db8::/16", False),
    ("IpAddress", "aws:SourceIp", "not-an-ip", False),
    ("StringEquals", "aws:SourceIp", "203.0.113.0/24", False),
    ("IpAddress", "aws:SourceVpce", "203.0.113.0/24", False),
    ("NotIpAddress", "aws:SourceIp", "203.0.113.0/24", False),
    ("StringNotEquals", "aws:SourceVpce", "vpce-1a2b3c4d", False),
    ("StringNotLike", "aws:SourceVpce", "vpce-1a2b3c4d", False),
    ("ArnNotEquals", "aws:SourceArn", "arn:aws:sns:us-east-1:111122223333:t", False),
    ("StringLike", "aws:SourceVpc", "vpc-*", False),
    ("StringEquals", "aws:SourceVpc", "vpc-*", False),
    ("StringEquals", "aws:SourceVpce", "${aws:SourceVpce}", False),
    ("StringEqualsIfExists", "aws:SourceVpce", "vpce-1a2b3c4d", False),
    ("ArnEqualsIfExists", "aws:SourceArn", "arn:aws:sns:us-east-1:111122223333:t", False),
    ("IpAddressIfExists", "aws:SourceIp", "203.0.113.0/24", False),
    ("ForAllValues:StringEquals", "aws:PrincipalOrgID", "o-exampleorgid", False),
    ("ForAnyValue:StringEquals", "aws:PrincipalOrgID", "o-exampleorgid", True),
    ("ForAnyValue:StringNotEquals", "aws:PrincipalOrgID", "o-exampleorgid", False),
    ("StringEquals", "aws:Referer", "https://www.example.com/", False),
    ("StringLike", "aws:UserAgent", "ExampleBot/*", False),
    ("StringEquals", "aws:PrincipalTag/team", "example", False),
    ("Bool", "aws:SecureTransport", "true", False),
    ("NumericLessThan", "s3:max-keys", "10", False),
    ("Null", "aws:SourceVpce", "false", False),
    ("DateGreaterThan", "aws:CurrentTime", "2026-01-01T00:00:00Z", False),
    ("StringEquals", "AWS:SOURCEVPCE", "vpce-1a2b3c4d", True),
    ("NumericEquals", "aws:SourceAccount", "111122223333", False),
]


@pytest.mark.parametrize("op,key,value,narrowing", NARROW_CASES)
def test_narrowing_table(op, key, value, narrowing):
    v = C.evaluate_entry(op, key, value)
    assert v.narrowing is narrowing, v.reason


def test_list_values_all_must_be_fixed():
    assert C.evaluate_entry("StringEquals", "aws:SourceVpce", ["vpce-1", "vpce-2"]).narrowing
    assert not C.evaluate_entry("StringEquals", "aws:SourceVpce", ["vpce-1", "vpce-*"]).narrowing
    assert not C.evaluate_entry("IpAddress", "aws:SourceIp", ["203.0.113.0/24", "0.0.0.0/0"]).narrowing


def test_empty_value_list_does_not_narrow():
    assert not C.evaluate_entry("StringEquals", "aws:SourceVpce", []).narrowing


def test_weak_keys_flagged_weak():
    for key in ("aws:Referer", "aws:UserAgent", "AWS:REFERER"):
        v = C.evaluate_entry("StringLike", key, "x")
        assert v.weak and not v.narrowing


def test_foranyvalue_has_caveat():
    v = C.evaluate_entry("ForAnyValue:StringEquals", "aws:PrincipalOrgID", "o-x")
    assert v.caveat and "single-valued" in v.caveat


def test_forallvalues_reason_mentions_missing():
    v = C.evaluate_entry("ForAllValues:StringEquals", "aws:PrincipalOrgID", "o-x")
    assert "missing" in v.reason


def test_ifexists_reason_mentions_missing():
    assert "missing" in C.evaluate_entry("StringEqualsIfExists", "aws:SourceVpce", "v").reason


def test_block_any_narrowing_entry_narrows_statement():
    res = C.evaluate({"StringLike": {"aws:Referer": "x"}, "StringEquals": {"aws:SourceVpce": "vpce-1"}})
    assert res.narrowing
    assert res.weak_keys == ["aws:Referer"]


def test_block_without_narrowing():
    res = C.evaluate({"StringLike": {"aws:Referer": "x"}})
    assert not res.narrowing


def test_bad_condition_shapes():
    assert C.evaluate("nope").problems
    assert C.evaluate({"StringEquals": "x"}).problems
    assert C.evaluate(None).verdicts == []


def test_values_for():
    res = C.evaluate({"StringEquals": {"aws:PrincipalAccount": ["444455556666"]}})
    assert res.values_for("aws:PrincipalAccount") == ["444455556666"]


def test_bool_values_stringified():
    v = C.evaluate_entry("Bool", "aws:SecureTransport", False)
    assert v.values == ["false"]


@pytest.mark.parametrize("cond,expected", [
    ({"Bool": {"aws:SecureTransport": "false"}}, True),
    ({"Bool": {"aws:SecureTransport": False}}, True),
    ({"BoolIfExists": {"aws:SecureTransport": "false"}}, True),
    ({"Bool": {"aws:SecureTransport": ["false"]}}, True),
    ({"Bool": {"aws:SecureTransport": "true"}}, False),
    ({"ForAnyValue:Bool": {"aws:SecureTransport": "false"}}, False),
    ({"StringEquals": {"aws:SecureTransport": "false"}}, False),
    (None, False),
])
def test_secure_transport_false(cond, expected):
    assert C.is_secure_transport_false(cond) is expected


@pytest.mark.parametrize("op,base,set_op,if_exists", [
    ("StringEquals", "stringequals", "", False),
    ("StringLikeIfExists", "stringlike", "", True),
    ("ForAnyValue:StringEquals", "stringequals", "foranyvalue", False),
    ("ForAllValues:ArnLikeIfExists", "arnlike", "forallvalues", True),
])
def test_parse_operator(op, base, set_op, if_exists):
    po = C.parse_operator(op)
    assert (po.base, po.set_op, po.if_exists) == (base, set_op, if_exists)


def test_doc_url_is_block_public_access_page():
    assert C.DOC_URL.endswith("access-control-block-public-access.html")


def test_every_narrowing_key_has_display_name():
    assert set(C.NARROWING_KEYS) == set(C.KEY_DISPLAY)
