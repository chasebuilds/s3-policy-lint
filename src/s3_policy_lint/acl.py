"""Bucket ACL analysis (get-bucket-acl output: {"Owner": {...}, "Grants": [...]})."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import actions as A

ALL_USERS = "AllUsers"
AUTH_USERS = "AuthenticatedUsers"
LOG_DELIVERY = "LogDelivery"

PERMISSIONS = ("READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL")

# What each ACL permission means on a bucket (S3 User Guide, ACL overview).
PERMISSION_CATEGORIES = {
    "READ": {A.LIST},
    "WRITE": {A.WRITE},
    "READ_ACP": {A.READ_ACP},
    "WRITE_ACP": {A.WRITE_ACP},
    "FULL_CONTROL": {A.LIST, A.WRITE, A.READ_ACP, A.WRITE_ACP},
}


def group_of(uri: str) -> str | None:
    """Map a predefined-group URI to its short name. Accepts http and https."""
    u = (uri or "").strip().rstrip("/")
    for name, path in ((ALL_USERS, "/groups/global/AllUsers"), (AUTH_USERS, "/groups/global/AuthenticatedUsers"),
                       (LOG_DELIVERY, "/groups/s3/LogDelivery")):
        if u.endswith("acs.amazonaws.com" + path):
            return name
    return None


@dataclass
class Grant:
    grantee_type: str
    grantee: str
    permission: str
    group: str | None = None

    @property
    def public(self) -> bool:
        return self.group in (ALL_USERS, AUTH_USERS)

    def to_dict(self) -> dict:
        return {"grantee_type": self.grantee_type, "grantee": self.grantee, "permission": self.permission,
                "group": self.group, "public": self.public}


@dataclass
class AclAnalysis:
    owner_id: str | None = None
    grants: list[Grant] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def public_grants(self) -> list[Grant]:
        return [g for g in self.grants if g.public]

    @property
    def other_account_grants(self) -> list[Grant]:
        return [g for g in self.grants if g.grantee_type in ("CanonicalUser", "AmazonCustomerByEmail")
                and g.grantee != self.owner_id]

    def public_categories(self) -> set[str]:
        out: set[str] = set()
        for g in self.public_grants:
            out |= PERMISSION_CATEGORIES.get(g.permission, set())
        return out

    def to_dict(self) -> dict:
        return {"owner_id": self.owner_id, "grants": [g.to_dict() for g in self.grants], "problems": self.problems}


def analyze(data: object) -> AclAnalysis:
    res = AclAnalysis()
    if not isinstance(data, dict):
        res.problems.append("ACL export is not an object")
        return res
    owner = data.get("Owner")
    if isinstance(owner, dict):
        res.owner_id = owner.get("ID")
    grants = data.get("Grants", [])
    if not isinstance(grants, list):
        res.problems.append("Grants is not a list")
        return res
    for g in grants:
        if not isinstance(g, dict):
            res.problems.append("grant is not an object")
            continue
        grantee = g.get("Grantee") or {}
        perm = str(g.get("Permission", "")).upper()
        if perm not in PERMISSIONS:
            res.problems.append(f"unknown permission {perm!r}")
        gtype = str(grantee.get("Type", ""))
        if gtype == "Group":
            uri = str(grantee.get("URI", ""))
            res.grants.append(Grant(gtype, uri, perm, group_of(uri)))
        elif gtype == "CanonicalUser":
            res.grants.append(Grant(gtype, str(grantee.get("ID", "")), perm))
        elif gtype == "AmazonCustomerByEmail":
            res.grants.append(Grant(gtype, str(grantee.get("EmailAddress", "")), perm))
        else:
            res.grants.append(Grant(gtype or "Unknown", str(grantee), perm))
    return res
