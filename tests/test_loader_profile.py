import json

import pytest

from s3_policy_lint import loader as L
from s3_policy_lint import profile as PR


def write(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def test_dir_layout(tmp_path):
    write(tmp_path / "example-a" / "get-bucket-versioning.json", {"Status": "Enabled"})
    buckets, _ = L.load_dir(tmp_path)
    assert [b.name for b in buckets] == ["example-a"]
    assert buckets[0].get("get-bucket-versioning").status == L.OK
    assert buckets[0].get("get-bucket-policy").status == L.MISSING


def test_combined_layout(tmp_path):
    write(tmp_path / "example-b.json", {"get-bucket-versioning": {"Status": "Enabled"},
                                        "get-bucket-policy": {"Error": {"Code": "NoSuchBucketPolicy"}}})
    buckets, _ = L.load_dir(tmp_path)
    b = buckets[0]
    assert b.get("get-bucket-versioning").status == L.OK
    assert b.get("get-bucket-policy").status == L.ABSENT
    assert b.get("get-bucket-policy").code == "NoSuchBucketPolicy"


def test_dir_wins_over_combined(tmp_path):
    write(tmp_path / "example-c" / "get-bucket-versioning.json", {"Status": "Enabled"})
    write(tmp_path / "example-c.json", {"get-bucket-versioning": {"Status": "Suspended"}})
    b = L.load_dir(tmp_path)[0][0]
    assert b.get("get-bucket-versioning").data == {"Status": "Enabled"}


def test_account_dir_and_hidden_skipped(tmp_path):
    write(tmp_path / "_account" / "get-caller-identity.json", {"Account": "111122223333"})
    write(tmp_path / ".hidden" / "get-bucket-acl.json", {})
    buckets, acct = L.load_dir(tmp_path)
    assert buckets == []
    assert acct.get("get-caller-identity").data["Account"] == "111122223333"


def test_account_combined_file(tmp_path):
    write(tmp_path / "_account.json", {"get-public-access-block": {"PublicAccessBlockConfiguration": {}}})
    _, acct = L.load_dir(tmp_path)
    assert acct.get("get-public-access-block").status == L.OK


def test_empty_file_is_absent(tmp_path):
    write(tmp_path / "example-d" / "get-bucket-website.json", "  \n")
    assert L.load_dir(tmp_path)[0][0].get("get-bucket-website").status == L.ABSENT


def test_invalid_json(tmp_path):
    write(tmp_path / "example-e" / "get-bucket-cors.json", "{nope")
    ex = L.load_dir(tmp_path)[0][0].get("get-bucket-cors")
    assert ex.status == L.INVALID and "not valid JSON" in ex.error


def test_bom_tolerated(tmp_path):
    p = tmp_path / "example-f" / "get-bucket-versioning.json"
    p.parent.mkdir()
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps({"Status": "Enabled"}).encode())
    assert L.load_dir(tmp_path)[0][0].get("get-bucket-versioning").status == L.OK


def test_unknown_files_ignored(tmp_path):
    write(tmp_path / "example-g" / "notes.json", {})
    assert L.load_dir(tmp_path)[0][0].files == {}


def test_missing_dir_error_has_no_path(tmp_path):
    with pytest.raises(FileNotFoundError) as e:
        L.load_dir(tmp_path / "nope")
    assert str(tmp_path) not in str(e.value)


def test_classify_none_absent():
    assert L.classify(None).status == L.ABSENT


def test_export_to_dict():
    assert L.Export(L.ABSENT, code="X").to_dict() == {"status": L.ABSENT, "code": "X"}


# ---------- profiles ----------

def test_builtin_profiles():
    assert PR.load("default").name == "default"
    assert PR.load("default.toml").require_versioning
    s = PR.load("strict")
    assert s.require_kms and s.require_mfa_delete and s.severity["S3L019"] == "medium"


def test_profile_file(tmp_path):
    p = tmp_path / "mine.toml"
    p.write_text('[settings]\nrequire_kms = true\ntrusted_accounts = ["444455556666"]\n'
                 '[checks]\ndisabled = ["s3l016"]\n[severity]\nS3L014 = "LOW"\n', encoding="utf-8")
    prof = PR.load(str(p))
    assert prof.name == "mine" and prof.require_kms
    assert prof.trusted_accounts == ["444455556666"]
    assert prof.disabled == ["S3L016"] and prof.severity == {"S3L014": "low"}


@pytest.mark.parametrize("text,needle", [
    ("[settings]\nrequire_kms = 'yes'\n", "true or false"),
    ("[settings]\ntrusted_accounts = 'x'\n", "list of strings"),
    ("[severity]\nS3L001 = 'urgent'\n", "one of"),
    ("not toml [", "not valid TOML"),
    ("settings = 3\n", "must be a table"),
])
def test_profile_errors(tmp_path, text, needle):
    p = tmp_path / "bad.toml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(PR.ProfileError, match=needle):
        PR.load(str(p))


def test_profile_not_found():
    with pytest.raises(PR.ProfileError, match="not found"):
        PR.load("no-such-profile")


def test_profile_to_dict_sorted():
    d = PR.Profile(trusted_accounts=["2", "1"]).to_dict()
    assert d["trusted_accounts"] == ["1", "2"]
