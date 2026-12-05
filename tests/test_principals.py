import pytest

from s3_policy_lint import principals as P


@pytest.mark.parametrize("value,kind,account", [
    ("*", P.PUBLIC, None),
    ({"AWS": "*"}, P.PUBLIC, None),
    ({"AWS": ["*"]}, P.PUBLIC, None),
    ({"AWS": "111122223333"}, P.ACCOUNT, "111122223333"),
    ({"AWS": "arn:aws:iam::111122223333:root"}, P.ACCOUNT, "111122223333"),
    ({"AWS": "arn:aws-us-gov:iam::111122223333:root"}, P.ACCOUNT, "111122223333"),
    ({"AWS": "arn:aws-cn:iam::111122223333:root"}, P.ACCOUNT, "111122223333"),
    ({"AWS": "arn:aws:iam::444455556666:role/example-role"}, P.IAM, "444455556666"),
    ({"AWS": "arn:aws:iam::444455556666:user/example-user"}, P.IAM, "444455556666"),
    ({"AWS": "arn:aws:sts::444455556666:assumed-role/r/s"}, P.IAM, "444455556666"),
    ({"AWS": "arn:aws:sts::444455556666:federated-user/u"}, P.IAM, "444455556666"),
    ({"Service": "cloudfront.amazonaws.com"}, P.SERVICE, None),
    ({"CanonicalUser": "4" * 64}, P.CANONICAL, None),
    ({"Federated": "cognito-identity.amazonaws.com"}, P.FEDERATED, None),
    ({"AWS": "AIDAEXAMPLEUNIQUEID"}, P.UNKNOWN, None),
    ({"AWS": "arn:aws:iam::*:root"}, P.INVALID, None),
    ({"Service": "*"}, P.INVALID, None),
])
def test_principal_forms(value, kind, account):
    ps, _ = P.parse_principal(value)
    assert ps[0].kind == kind
    assert ps[0].account == account


def test_mixed_principal_list():
    ps, problems = P.parse_principal({"AWS": ["111122223333", "arn:aws:iam::444455556666:root"],
                                      "CanonicalUser": "abc"})
    assert {p.kind for p in ps} == {P.ACCOUNT, P.CANONICAL}
    assert P.accounts(ps) == {"111122223333", "444455556666"}
    assert problems == []


def test_missing_principal_is_problem():
    ps, problems = P.parse_principal(None)
    assert ps == [] and problems


def test_bad_string_principal():
    ps, problems = P.parse_principal("everyone")
    assert ps[0].kind == P.INVALID and problems


def test_non_dict_principal():
    _, problems = P.parse_principal(42)
    assert problems


def test_unknown_principal_type():
    ps, problems = P.parse_principal({"Weird": "x"})
    assert ps[0].kind == P.UNKNOWN and problems


def test_is_public_helper():
    assert P.is_public(P.parse_principal("*")[0])
    assert not P.is_public(P.parse_principal({"AWS": "111122223333"})[0])


@pytest.mark.parametrize("value,needle", [
    ("*", "anyone"),
    ({"AWS": "111122223333"}, "AWS account 111122223333"),
    ({"Service": "logging.s3.amazonaws.com"}, "AWS service"),
    ({"CanonicalUser": "4" * 64}, "canonical user"),
])
def test_describe(value, needle):
    assert needle in P.parse_principal(value)[0][0].describe()
