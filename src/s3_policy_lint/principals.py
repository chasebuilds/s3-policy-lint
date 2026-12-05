"""Parse the Principal / NotPrincipal element of a bucket policy statement."""

from __future__ import annotations

import re
from dataclasses import dataclass

PUBLIC = "public"  # "*" or {"AWS": "*"}
ACCOUNT = "account"  # 12-digit id or arn:aws:iam::ID:root
IAM = "iam"  # user, role, assumed-role session or federated user in an account
SERVICE = "service"  # e.g. cloudfront.amazonaws.com
CANONICAL = "canonical"  # S3 canonical user id
FEDERATED = "federated"
INVALID = "invalid"  # partial wildcard or wrong shape; AWS would reject it
UNKNOWN = "unknown"  # unique ids (AIDA...) and anything else

_ACCOUNT_ID = re.compile(r"^\d{12}$")
_ROOT_ARN = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):root$")
_IAM_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::(\d{12}):(user|role|assumed-role|federated-user)/.+$")


@dataclass(frozen=True)
class Principal:
    kind: str
    value: str
    account: str | None = None

    def describe(self) -> str:
        if self.kind == PUBLIC:
            return "anyone (Principal *)"
        if self.kind == ACCOUNT:
            return f"AWS account {self.account}"
        if self.kind == IAM:
            return f"{self.value} (account {self.account})"
        if self.kind == SERVICE:
            return f"AWS service {self.value}"
        if self.kind == CANONICAL:
            return f"canonical user {self.value[:12]}..."
        if self.kind == FEDERATED:
            return f"federated identity {self.value}"
        if self.kind == INVALID:
            return f"invalid principal {self.value!r}"
        return f"principal {self.value!r}"


def _aws_value(v: str) -> Principal:
    v = v.strip()
    if v == "*":
        return Principal(PUBLIC, "*")
    if _ACCOUNT_ID.match(v):
        return Principal(ACCOUNT, v, v)
    m = _ROOT_ARN.match(v)
    if m:
        return Principal(ACCOUNT, v, m.group(1))
    m = _IAM_ARN.match(v)
    if m:
        return Principal(IAM, v, m.group(2))
    if "*" in v or "?" in v:
        return Principal(INVALID, v)
    return Principal(UNKNOWN, v)


def _as_list(v: object) -> list:
    if isinstance(v, list):
        return v
    return [v]


def parse_principal(value: object) -> tuple[list[Principal], list[str]]:
    """Return (principals, problems). Problems describe shapes AWS would reject."""
    problems: list[str] = []
    out: list[Principal] = []
    if value is None:
        return out, ["statement has no Principal"]
    if isinstance(value, str):
        if value.strip() == "*":
            return [Principal(PUBLIC, "*")], problems
        return [Principal(INVALID, value)], [f"Principal string must be '*', got {value!r}"]
    if not isinstance(value, dict):
        return [Principal(INVALID, str(value))], ["Principal must be '*' or an object"]
    for key in sorted(value):
        for item in _as_list(value[key]):
            if not isinstance(item, str):
                out.append(Principal(INVALID, str(item)))
                problems.append(f"non-string principal value under {key}")
                continue
            k = key.lower()
            if k == "aws":
                p = _aws_value(item)
                if p.kind == INVALID:
                    problems.append(f"partial wildcard in principal {item!r} is not allowed")
                out.append(p)
            elif k == "service":
                if "*" in item:
                    out.append(Principal(INVALID, item))
                    problems.append("service principal cannot be a wildcard")
                else:
                    out.append(Principal(SERVICE, item))
            elif k == "canonicaluser":
                out.append(Principal(CANONICAL, item))
            elif k == "federated":
                out.append(Principal(FEDERATED, item))
            else:
                out.append(Principal(UNKNOWN, f"{key}:{item}"))
                problems.append(f"unknown principal type {key!r}")
    return out, problems


def is_public(principals: list[Principal]) -> bool:
    return any(p.kind == PUBLIC for p in principals)


def accounts(principals: list[Principal]) -> set[str]:
    return {p.account for p in principals if p.account}
