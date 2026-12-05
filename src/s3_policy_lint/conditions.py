"""Decide whether a statement's Condition block narrows a wildcard principal.

Source: Amazon S3 User Guide, "Blocking public access to your Amazon S3 storage",
section "The meaning of public". A bucket policy is non-public only if it grants
access to fixed values (no wildcard, no policy variable) of a principal or of one of
the condition keys listed there. This module encodes that list plus the operator
rules below, which are this tool's reading of the IAM condition operator docs:

* Positive matching operators narrow: StringEquals, StringEqualsIgnoreCase,
  StringLike, ArnEquals, ArnLike, IpAddress.
* Negated operators (StringNotEquals, ArnNotLike, NotIpAddress, ...) never narrow:
  they exclude some callers and let everyone else in.
* `...IfExists` never narrows: the condition is true when the key is missing, and
  anonymous callers lack most of these keys.
* `ForAllValues:` never narrows: it is true when the key is missing or empty.
* `ForAnyValue:` with a positive operator narrows (false when the key is missing),
  but is reported with a caveat because these keys are single-valued.
* aws:SourceIp narrows only if every CIDR is /8 or longer (IPv4) or /32 or longer
  (IPv6); broader ranges are public per the AWS note.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .actions import has_wildcard

DOC_URL = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"

# lowercase key -> value kind
NARROWING_KEYS: dict[str, str] = {
    "aws:sourceip": "ip",
    "aws:sourcearn": "arn",
    "aws:sourcevpc": "string",
    "aws:sourcevpce": "string",
    "aws:sourceowner": "string",
    "aws:sourceaccount": "string",
    "aws:userid": "userid",
    "s3:dataaccesspointarn": "accesspoint",
    "s3:dataaccesspointaccount": "string",
    "aws:principalorgid": "string",
    "aws:principalaccount": "string",
    "aws:principalarn": "arn",
}

# display spelling for docs and explain output
KEY_DISPLAY = {
    "aws:sourceip": "aws:SourceIp",
    "aws:sourcearn": "aws:SourceArn",
    "aws:sourcevpc": "aws:SourceVpc",
    "aws:sourcevpce": "aws:SourceVpce",
    "aws:sourceowner": "aws:SourceOwner",
    "aws:sourceaccount": "aws:SourceAccount",
    "aws:userid": "aws:userid",
    "s3:dataaccesspointarn": "s3:DataAccessPointArn",
    "s3:dataaccesspointaccount": "s3:DataAccessPointAccount",
    "aws:principalorgid": "aws:PrincipalOrgID",
    "aws:principalaccount": "aws:PrincipalAccount",
    "aws:principalarn": "aws:PrincipalArn",
}

# Keys a caller controls; they are not a security control.
WEAK_KEYS = {"aws:referer": "aws:Referer", "aws:useragent": "aws:UserAgent"}

POSITIVE_OPS = {"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress"}
STRING_OPS = {"stringequals", "stringequalsignorecase", "stringlike"}
ARN_OPS = {"arnequals", "arnlike"}

_ACCESS_POINT = re.compile(r"^arn:aws[a-z-]*:s3:[a-z0-9-]+:(\d{12}):accesspoint/(.*)$")
_ROLE_ID_PATTERN = re.compile(r"^[A-Za-z0-9]+:\*$")
_PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


@dataclass
class CondVerdict:
    operator: str
    key: str
    values: list[str]
    narrowing: bool
    reason: str
    weak: bool = False
    caveat: str = ""

    def to_dict(self) -> dict:
        return {
            "operator": self.operator,
            "key": self.key,
            "values": self.values,
            "narrowing": self.narrowing,
            "weak": self.weak,
            "reason": self.reason,
            "caveat": self.caveat,
        }


@dataclass
class ParsedOperator:
    raw: str
    base: str  # lowercase, no qualifier/suffix
    set_op: str = ""  # "forallvalues" | "foranyvalue" | ""
    if_exists: bool = False


def parse_operator(op: str) -> ParsedOperator:
    raw = op
    s = op.strip()
    set_op = ""
    if ":" in s:
        q, s = s.split(":", 1)
        set_op = q.lower()
    low = s.lower()
    if_exists = low.endswith("ifexists")
    if if_exists:
        low = low[: -len("ifexists")]
    return ParsedOperator(raw=raw, base=low, set_op=set_op, if_exists=if_exists)


def _str_values(v: object) -> list[str]:
    items = v if isinstance(v, list) else [v]
    out = []
    for i in items:
        if isinstance(i, bool):
            out.append("true" if i else "false")
        else:
            out.append(str(i))
    return out


def _is_variable(v: str) -> bool:
    return "${" in v


def _ip_fixed(v: str) -> tuple[bool, str]:
    try:
        net = ipaddress.ip_network(v.strip(), strict=False)
    except ValueError:
        return False, f"{v!r} is not a valid CIDR"
    if net.version == 4:
        if net.prefixlen < 8 and not any(net.subnet_of(p) for p in _PRIVATE_V4):
            return False, f"{v} is broader than /8"
    elif net.prefixlen < 32:
        return False, f"{v} is broader than /32 for IPv6"
    return True, ""


def _value_fixed(kind: str, op: str, v: str) -> tuple[bool, str]:
    if _is_variable(v):
        return False, f"{v!r} uses a policy variable"
    if kind == "ip":
        return _ip_fixed(v)
    if kind == "userid":
        if not has_wildcard(v) or _ROLE_ID_PATTERN.match(v):
            return True, ""
        return False, f"{v!r} contains a wildcard outside the ROLEID:* pattern"
    if kind == "accesspoint":
        m = _ACCESS_POINT.match(v)
        if m and not has_wildcard(v[: v.lower().index(":accesspoint/")]):
            return True, ""
        if has_wildcard(v):
            return False, f"{v!r} has a wildcard outside the access point name"
        return True, ""
    if has_wildcard(v):
        return False, f"{v!r} contains a wildcard"
    return True, ""


def evaluate_entry(operator: str, key: str, value: object) -> CondVerdict:
    """Judge one operator/key/value-list entry of a Condition block."""
    po = parse_operator(operator)
    values = _str_values(value)
    k = key.strip().lower()
    weak = k in WEAK_KEYS
    disp = KEY_DISPLAY.get(k, WEAK_KEYS.get(k, key))

    def verdict(ok: bool, reason: str, caveat: str = "") -> CondVerdict:
        return CondVerdict(operator, disp, values, ok, reason, weak=weak, caveat=caveat)

    if weak:
        return verdict(False, f"{disp} is sent by the caller and can be set to anything; not a security control")
    if k not in NARROWING_KEYS:
        return verdict(False, f"{disp} is not on the AWS list of keys that make a policy non-public")
    if po.base not in POSITIVE_OPS:
        return verdict(False, f"{po.raw} is a negated or non-matching operator; it lets everyone else in")
    if po.if_exists:
        return verdict(False, f"{po.raw} is true when {disp} is missing, so callers without the key get in")
    if po.set_op == "forallvalues":
        return verdict(False, f"{po.raw} is true when {disp} is missing or empty")
    kind = NARROWING_KEYS[k]
    if kind == "ip" and po.base != "ipaddress":
        return verdict(False, f"{disp} must be compared with IpAddress, not {po.raw}")
    if po.base == "ipaddress" and kind != "ip":
        return verdict(False, f"IpAddress does not apply to {disp}")
    if kind in ("arn", "accesspoint") and po.base not in ARN_OPS | STRING_OPS:
        return verdict(False, f"{po.raw} does not compare ARNs")
    if not values:
        return verdict(False, "no values")
    for v in values:
        ok, why = _value_fixed(kind, po.base, v)
        if not ok:
            return verdict(False, f"not a fixed value: {why}")
    caveat = ""
    if po.set_op == "foranyvalue":
        caveat = (
            f"ForAnyValue on single-valued {disp} still requires a match, but AWS advises against set "
            "operators on single-valued keys"
        )
    return verdict(True, f"{disp} is limited to fixed value(s) {', '.join(values)}", caveat)


@dataclass
class ConditionResult:
    verdicts: list[CondVerdict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def narrowing(self) -> bool:
        return any(v.narrowing for v in self.verdicts)

    @property
    def weak_keys(self) -> list[str]:
        return sorted({v.key for v in self.verdicts if v.weak})

    def values_for(self, key: str, narrowing_only: bool = True) -> list[str]:
        k = key.lower()
        out: list[str] = []
        for v in self.verdicts:
            if v.key.lower() == k and (v.narrowing or not narrowing_only):
                out.extend(v.values)
        return out


def evaluate(condition: object) -> ConditionResult:
    """Evaluate a whole Condition block (all entries are ANDed by AWS)."""
    res = ConditionResult()
    if condition is None:
        return res
    if not isinstance(condition, dict):
        res.problems.append("Condition must be an object")
        return res
    for op in sorted(condition):
        block = condition[op]
        if not isinstance(block, dict):
            res.problems.append(f"Condition operator {op!r} must map keys to values")
            continue
        for key in sorted(block):
            res.verdicts.append(evaluate_entry(op, key, block[key]))
    return res


def is_secure_transport_false(condition: object) -> bool:
    """True if the block contains Bool / BoolIfExists aws:SecureTransport = false."""
    if not isinstance(condition, dict):
        return False
    for op, block in condition.items():
        po = parse_operator(op)
        if po.base != "bool" or not isinstance(block, dict) or po.set_op:
            continue
        for key, val in block.items():
            if key.lower() == "aws:securetransport" and [s.lower() for s in _str_values(val)] == ["false"]:
                return True
    return False
