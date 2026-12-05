import json

import pytest

from s3_policy_lint import actions as A
from s3_policy_lint import policy as POL
from tests.conftest import B, stmt, tls, wrap


def doc(*s):
    return {"Version": "2012-10-17", "Statement": list(s)}


def analyze(*s, bucket=B):
    return POL.analyze(doc(*s), bucket)


# ---------- policy-in-string parsing ----------

def test_policy_string_inside_json():
    d = POL.load_document(wrap(stmt()))
    assert d["Statement"][0]["Effect"] == "Allow"


def test_raw_policy_dict():
    assert POL.load_document(doc(stmt()))["Statement"]


def test_policy_already_decoded_under_policy_key():
    assert POL.load_document({"Policy": doc(stmt())})["Statement"]


def test_policy_json_string_top_level():
    assert POL.load_document(json.dumps(doc(stmt())))["Statement"]


def test_single_statement_object():
    d = POL.load_document({"Statement": stmt()})
    assert len(POL.parse_statements(d)) == 1


@pytest.mark.parametrize("bad,needle", [
    ({"Policy": "{not json"}, "not valid JSON"),
    ("{nope", "not valid JSON"),
    ({"Policy": json.dumps({"Version": "2012-10-17"})}, "no Statement"),
    ({"Policy": json.dumps([1, 2])}, "JSON object"),
    ({"Statement": "x"}, "object or a list"),
    (42, "JSON object"),
])
def test_invalid_policies(bad, needle):
    with pytest.raises(POL.PolicyError, match=needle):
        POL.load_document(bad)


def test_invalid_reports_line_and_column():
    pa = POL.analyze_export({"Policy": '{"Statement": [ {"Effect": ]}'}, B)
    assert pa.error and "line 1 column" in pa.error


# ---------- public decisions ----------

def test_wildcard_get_is_public():
    pa = analyze(stmt())
    assert pa.public and pa.public_categories == {A.READ}


def test_aws_star_is_public():
    assert analyze(stmt(principal={"AWS": "*"})).public


def test_account_principal_not_public():
    assert not analyze(stmt(principal={"AWS": "444455556666"})).public


def test_service_principal_not_public():
    assert not analyze(stmt(principal={"Service": "cloudfront.amazonaws.com"})).public


def test_fixed_vpce_not_public():
    assert not analyze(stmt(Condition={"StringEquals": {"aws:SourceVpce": "vpce-1"}})).public


def test_wildcard_vpc_public():
    assert analyze(stmt(Condition={"StringLike": {"aws:SourceVpc": "vpc-*"}})).public


def test_referer_still_public_and_weak():
    pa = analyze(stmt(Condition={"StringLike": {"aws:Referer": "https://www.example.com/*"}}))
    assert pa.public
    assert pa.statements[0].cond.weak_keys == ["aws:Referer"]


def test_deny_never_public():
    assert not analyze(stmt("Deny")).public


def test_allow_notprincipal_public_clean():
    s = {"Effect": "Allow", "NotPrincipal": {"AWS": "111122223333"}, "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{B}/*"}
    pa = analyze(s)
    assert pa.public and pa.statements[0].stmt.not_principal


def test_list_on_bucket_arn_is_list_category():
    pa = analyze(stmt(action="s3:ListBucket", resource=f"arn:aws:s3:::{B}"))
    assert pa.public_categories == {A.LIST}


def test_put_is_write_category():
    assert analyze(stmt(action="s3:PutObject")).public_categories == {A.WRITE}


def test_star_on_both_arns_covers_all_categories():
    pa = analyze(stmt(action="s3:*", resource=[f"arn:aws:s3:::{B}", f"arn:aws:s3:::{B}/*"]))
    assert {A.READ, A.LIST, A.WRITE, A.WRITE_ACP, A.CONFIG_WRITE} <= pa.public_categories


def test_not_action_allow_public():
    s = {"Effect": "Allow", "Principal": "*", "NotAction": "s3:Delete*", "Resource": f"arn:aws:s3:::{B}/*"}
    pa = analyze(s)
    assert pa.public and A.READ in pa.public_categories
    assert "s3:DeleteObject" not in pa.statements[0].actions


def test_not_resource_allow():
    s = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "NotResource": f"arn:aws:s3:::{B}/private/*"}
    assert analyze(s).public


def test_not_resource_excluding_all_objects():
    s = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "NotResource": f"arn:aws:s3:::{B}/*"}
    assert not analyze(s).public


def test_other_bucket_resource_not_public_here():
    pa = analyze(stmt(resource="arn:aws:s3:::example-other/*"))
    assert not pa.public
    assert "no Resource entry" in pa.statements[0].never_matches


def test_prefix_resource_applies_to_some_objects():
    pa = analyze(stmt(resource=f"arn:aws:s3:::{B}/public/*"))
    assert pa.public
    assert "some objects" in pa.statements[0].reading


def test_wildcard_bucket_resource():
    assert analyze(stmt(resource="arn:aws:s3:::example-*/*")).public


def test_resource_star():
    assert analyze(stmt(resource="*")).public


def test_unknown_action_public():
    pa = analyze(stmt(action="s3:NotASupportedAction"))
    assert pa.public and A.UNKNOWN in pa.public_categories


# ---------- hygiene ----------

def test_object_action_on_bucket_arn_never_matches():
    pa = analyze(stmt(principal={"AWS": "111122223333"}, resource=f"arn:aws:s3:::{B}"))
    assert "object-level" in pa.statements[0].never_matches


def test_bucket_action_on_object_arn_never_matches():
    pa = analyze(stmt(principal={"AWS": "111122223333"}, action="s3:ListBucket"))
    assert "bucket-level" in pa.statements[0].never_matches


def test_matching_statement_has_no_never_match():
    assert analyze(stmt()).statements[0].never_matches is None


def test_duplicate_sids():
    pa = analyze(stmt(Sid="A"), stmt(Sid="A"), stmt(Sid="B"))
    assert pa.duplicate_sids == ["A"]


def test_unconditional_deny_overshadows_allow():
    pa = analyze(stmt(Sid="Allow"), stmt("Deny", Sid="DenyAll", action="s3:*"))
    assert not pa.public
    assert pa.statements[0].overshadowed_by == ["Sid 'DenyAll'"]


def test_partial_overshadow_keeps_public():
    pa = analyze(stmt(action=["s3:GetObject", "s3:PutObject"]), stmt("Deny", action="s3:PutObject"))
    assert pa.public and pa.public_categories == {A.READ}


def test_conditional_deny_does_not_overshadow():
    pa = analyze(stmt(), stmt("Deny", Condition={"Bool": {"aws:SecureTransport": "false"}}))
    assert pa.public


def test_problems_recorded():
    pa = analyze({"Effect": "Maybe", "Principal": "*", "Action": "s3:GetObject"})
    probs = pa.statements[0].stmt.problems
    assert any("Effect" in p for p in probs) and any("Resource" in p for p in probs)


def test_non_object_statement():
    pa = POL.analyze({"Statement": ["oops"]}, B)
    assert pa.statements[0].stmt.problems


# ---------- TLS deny ----------

def test_tls_full():
    assert analyze(tls()).tls_deny == "full"


def test_tls_partial_objects_only():
    s = tls()
    s["Resource"] = f"arn:aws:s3:::{B}/*"
    assert analyze(s).tls_deny == "partial"


def test_tls_partial_some_actions():
    s = tls()
    s["Action"] = "s3:GetObject"
    assert analyze(s).tls_deny == "partial"


def test_tls_missing():
    assert analyze(stmt()).tls_deny is None


def test_tls_named_principal_not_counted():
    s = tls()
    s["Principal"] = {"AWS": "111122223333"}
    assert analyze(s).tls_deny is None


# ---------- cross-account extraction ----------

def test_cross_accounts_from_principal():
    pa = analyze(stmt(principal={"AWS": ["arn:aws:iam::444455556666:root", "777788889999"]}))
    assert pa.statements[0].cross_accounts == {"444455556666", "777788889999"}


def test_cross_accounts_from_condition():
    pa = analyze(stmt(Condition={"StringEquals": {"aws:PrincipalAccount": "444455556666"}}))
    assert not pa.public
    assert pa.statements[0].cross_accounts == {"444455556666"}


def test_cross_accounts_from_principal_arn_condition():
    pa = analyze(stmt(Condition={"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::444455556666:role/r"}}))
    assert pa.statements[0].cross_accounts == {"444455556666"}


# ---------- explain text ----------

def test_reading_and_why_text():
    sa = analyze(stmt(Sid="PublicRead")).statements[0]
    assert sa.reading.startswith("Sid 'PublicRead' allows anyone (Principal *) to read objects")
    assert sa.why.startswith("Public:")


def test_why_for_narrowed():
    sa = analyze(stmt(Condition={"StringEquals": {"aws:SourceVpce": "vpce-1"}})).statements[0]
    assert "aws:SourceVpce" in sa.why and sa.why.startswith("Not public")


def test_guess_bucket():
    assert POL.guess_bucket(doc(stmt())) == B
    assert POL.guess_bucket(doc(stmt(resource="*"))) == "example-bucket"


def test_to_dict_round_trip_is_json():
    json.dumps(analyze(stmt(), tls()).to_dict())


@pytest.mark.parametrize("pattern,expected", [
    (f"arn:aws:s3:::{B}/*", True),
    (f"arn:aws:s3:::{B}/logs/*", True),
    (f"arn:aws:s3:::{B}/a?c", True),
    (f"arn:aws:s3:::{B}", False),
    ("arn:aws:s3:::*/*", True),
    ("arn:aws:s3:::*", True),
    ("arn:aws:s3:::other/*", False),
    ("*", True),
])
def test_pattern_matches_objects(pattern, expected):
    assert POL.pattern_matches_objects(pattern, B) is expected
