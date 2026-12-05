"""Bucket policy parsing and per-statement analysis (no AWS calls)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import actions as A
from . import conditions as C
from . import principals as P

S3_ARN_PREFIX = "arn:aws:s3:::"


class PolicyError(ValueError):
    pass


def load_document(obj: object) -> dict:
    """Accept get-bucket-policy output ({"Policy": "<json string>"}), a raw policy dict,
    or a JSON string. Raise PolicyError on anything unparseable."""
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except json.JSONDecodeError as e:
            raise PolicyError(f"policy is not valid JSON: {e.msg} at line {e.lineno} column {e.colno}") from e
    if isinstance(obj, dict) and "Policy" in obj and "Statement" not in obj:
        inner = obj["Policy"]
        if isinstance(inner, str):
            try:
                inner = json.loads(inner)
            except json.JSONDecodeError as e:
                raise PolicyError(
                    f"Policy string is not valid JSON: {e.msg} at line {e.lineno} column {e.colno}"
                ) from e
        obj = inner
    if not isinstance(obj, dict):
        raise PolicyError("policy document must be a JSON object")
    if "Statement" not in obj:
        raise PolicyError("policy document has no Statement")
    st = obj["Statement"]
    if not isinstance(st, (list, dict)):
        raise PolicyError("Statement must be an object or a list")
    return obj


def _strs(v: object) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


@dataclass
class Statement:
    index: int
    sid: str | None
    effect: str
    principals: list[P.Principal]
    not_principal: bool
    actions: list[str]
    not_action: bool
    resources: list[str]
    not_resource: bool
    condition: object
    problems: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"Sid {self.sid!r}" if self.sid else f"statement #{self.index + 1}"


def parse_statements(doc: dict) -> list[Statement]:
    raw = doc["Statement"]
    items = raw if isinstance(raw, list) else [raw]
    out: list[Statement] = []
    for i, s in enumerate(items):
        problems: list[str] = []
        if not isinstance(s, dict):
            out.append(Statement(i, None, "Invalid", [], False, [], False, [], False, None,
                                 ["statement is not an object"], {}))
            continue
        effect = str(s.get("Effect", ""))
        if effect not in ("Allow", "Deny"):
            problems.append(f"Effect must be Allow or Deny, got {effect!r}")
        not_principal = "NotPrincipal" in s
        if "Principal" in s and not_principal:
            problems.append("statement has both Principal and NotPrincipal")
        pval = s.get("NotPrincipal") if not_principal else s.get("Principal")
        principals, pprob = P.parse_principal(pval)
        problems += pprob
        not_action = "NotAction" in s
        acts = _strs(s.get("NotAction") if not_action else s.get("Action"))
        if not acts:
            problems.append("statement has no Action or NotAction")
        not_resource = "NotResource" in s
        res = _strs(s.get("NotResource") if not_resource else s.get("Resource"))
        if not res:
            problems.append("statement has no Resource or NotResource")
        sid = s.get("Sid")
        out.append(Statement(i, str(sid) if sid is not None else None, effect, principals, not_principal,
                             acts, not_action, res, not_resource, s.get("Condition"), problems, s))
    return out


# ---------- resource applicability ----------

def bucket_arn(bucket: str) -> str:
    return S3_ARN_PREFIX + bucket


def pattern_matches_bucket(pattern: str, bucket: str) -> bool:
    return A.glob_match(pattern, bucket_arn(bucket), ignore_case=False)


def pattern_matches_objects(pattern: str, bucket: str) -> bool:
    """Could this ARN pattern match some object key in the bucket? Approximation: build a
    probe key from the pattern's own key part, with each wildcard filled by 'x'."""
    if pattern.strip() == "*":
        return True
    base = bucket_arn(bucket) + "/"
    candidates = ["x"]
    if "/" in pattern:
        tail = pattern.split("/", 1)[1]
        candidates.append(tail.replace("*", "x").replace("?", "x") or "x")
    return any(A.glob_match(pattern, base + k, ignore_case=False) for k in candidates)


def pattern_covers_all_objects(pattern: str, bucket: str) -> bool:
    p = pattern.strip()
    if p in ("*", "arn:aws:s3:::*"):
        return True
    if "/" not in p:
        return False
    head, tail = p.split("/", 1)
    return tail == "*" and A.glob_match(head, bucket_arn(bucket), ignore_case=False)


def applicability(stmt: Statement, bucket: str) -> tuple[bool, bool]:
    """(applies to the bucket ARN, applies to at least some object ARNs)."""
    if stmt.not_resource:
        b = not any(pattern_matches_bucket(p, bucket) for p in stmt.resources)
        o = not any(pattern_covers_all_objects(p, bucket) for p in stmt.resources)
        return b, o
    b = any(pattern_matches_bucket(p, bucket) for p in stmt.resources)
    o = any(pattern_matches_objects(p, bucket) for p in stmt.resources)
    return b, o


def covers_all_objects(stmt: Statement, bucket: str) -> bool:
    if stmt.not_resource:
        return not any(pattern_matches_objects(p, bucket) for p in stmt.resources)
    return any(pattern_covers_all_objects(p, bucket) for p in stmt.resources)


def effective_actions(stmt: Statement, bucket: str) -> tuple[set[str], list[str]]:
    """Catalog actions this statement can actually apply to on this bucket, plus
    unrecognised literal s3 actions (kept when any resource applies)."""
    acts, unknown = A.expand(stmt.actions, negate=stmt.not_action)
    on_bucket, on_objects = applicability(stmt, bucket)
    keep = {a for a in acts if (A.resource_type(a) == A.BUCKET and on_bucket)
            or (A.resource_type(a) == A.OBJECT and on_objects)}
    return keep, (unknown if (on_bucket or on_objects) else [])


# ---------- analysis ----------

@dataclass
class StatementAnalysis:
    stmt: Statement
    public_principal: bool
    cond: C.ConditionResult
    public: bool
    actions: set[str]
    unknown_actions: list[str]
    remaining: set[str]  # public grant after unconditional public denies
    cross_accounts: set[str]
    never_matches: str | None
    reading: str
    why: str
    tls_deny: str | None = None  # "full" | "partial" | None
    overshadowed_by: list[str] = field(default_factory=list)

    @property
    def categories(self) -> set[str]:
        cats = A.categories(self.remaining)
        if self.unknown_actions and self.public:
            cats.add(A.UNKNOWN)
        return cats

    def to_dict(self) -> dict:
        s = self.stmt
        return {
            "index": s.index,
            "sid": s.sid,
            "effect": s.effect,
            "principal": [p.describe() for p in s.principals],
            "not_principal": s.not_principal,
            "action": s.actions,
            "not_action": s.not_action,
            "resource": s.resources,
            "not_resource": s.not_resource,
            "conditions": [v.to_dict() for v in self.cond.verdicts],
            "public": self.public,
            "categories": sorted(self.categories) if self.public else [],
            "cross_accounts": sorted(self.cross_accounts),
            "never_matches": self.never_matches,
            "tls_deny": self.tls_deny,
            "overshadowed_by": self.overshadowed_by,
            "problems": s.problems,
            "reading": self.reading,
            "why": self.why,
        }


@dataclass
class PolicyAnalysis:
    bucket: str
    statements: list[StatementAnalysis] = field(default_factory=list)
    error: str | None = None
    duplicate_sids: list[str] = field(default_factory=list)

    @property
    def public(self) -> bool:
        return any(s.public for s in self.statements)

    @property
    def public_statements(self) -> list[StatementAnalysis]:
        return [s for s in self.statements if s.public]

    @property
    def tls_deny(self) -> str | None:
        kinds = {s.tls_deny for s in self.statements if s.tls_deny}
        if "full" in kinds:
            return "full"
        return "partial" if kinds else None

    @property
    def public_categories(self) -> set[str]:
        out: set[str] = set()
        for s in self.public_statements:
            out |= s.categories
        return out

    def to_dict(self) -> dict:
        return {
            "error": self.error,
            "public": self.public,
            "duplicate_sids": self.duplicate_sids,
            "tls_deny": self.tls_deny,
            "statements": [s.to_dict() for s in self.statements],
        }


def _principal_text(stmt: Statement) -> str:
    names = [p.describe() for p in stmt.principals] or ["nobody"]
    text = ", ".join(names)
    return f"everyone except {text}" if stmt.not_principal else text


def _resource_text(stmt: Statement, bucket: str) -> str:
    on_b, on_o = applicability(stmt, bucket)
    if on_b and on_o:
        where = "the bucket and its objects"
    elif on_b:
        where = "the bucket itself"
    elif on_o:
        where = "all objects" if covers_all_objects(stmt, bucket) else "some objects"
    else:
        where = "nothing in this bucket"
    if stmt.not_resource:
        return f"{where} (every resource except {', '.join(stmt.resources)})"
    return where


def _never_matches(stmt: Statement, bucket: str, acts: set[str], unknown: list[str]) -> str | None:
    if not stmt.actions or not stmt.resources:
        return None
    on_b, on_o = applicability(stmt, bucket)
    if not on_b and not on_o:
        return f"no Resource entry refers to bucket {bucket}"
    if stmt.not_action or unknown:
        return None
    named, _ = A.expand(stmt.actions)
    if not named:
        if any(a.lower().startswith("s3") or a == "*" for a in stmt.actions):
            return None
        return "no S3 actions in Action"
    if acts:
        return None
    kinds = {A.resource_type(a) for a in named}
    if kinds == {A.OBJECT}:
        return "all actions are object-level but Resource only names the bucket ARN (add /*)"
    if kinds == {A.BUCKET}:
        return "all actions are bucket-level but Resource only names object ARNs"
    return None


def _is_unconditional_public_deny(s: Statement) -> bool:
    return (s.effect == "Deny" and not s.not_principal and P.is_public(s.principals)
            and not s.condition and not s.problems)


def analyze(doc: dict, bucket: str) -> PolicyAnalysis:
    stmts = parse_statements(doc)
    pa = PolicyAnalysis(bucket=bucket)
    seen: dict[str, int] = {}
    for s in stmts:
        if s.sid:
            seen[s.sid] = seen.get(s.sid, 0) + 1
    pa.duplicate_sids = sorted(k for k, n in seen.items() if n > 1)

    denies = [(s, effective_actions(s, bucket)[0]) for s in stmts if _is_unconditional_public_deny(s)]

    for s in stmts:
        cond = C.evaluate(s.condition)
        s.problems.extend(cond.problems)
        acts, unknown = effective_actions(s, bucket) if s.effect in ("Allow", "Deny") else (set(), [])
        # Allow + NotPrincipal grants to everyone outside the list: treat as public.
        public_principal = P.is_public(s.principals) or (s.effect == "Allow" and s.not_principal)
        public = (s.effect == "Allow" and public_principal and not cond.narrowing
                  and bool(acts or unknown))
        remaining = set(acts)
        overshadowed: list[str] = []
        if s.effect == "Allow" and remaining:
            for d, dacts in denies:
                hit = remaining & dacts
                if hit:
                    remaining -= hit
                    overshadowed.append(d.label)
        if public and not remaining and not unknown:
            public = False
        cross: set[str] = set()
        if s.effect == "Allow" and not s.not_principal and (acts or unknown):
            cross |= P.accounts(s.principals)
            if public_principal:
                for key in ("aws:PrincipalAccount", "aws:SourceAccount"):
                    cross |= {v for v in cond.values_for(key) if v.isdigit()}
                for arn in cond.values_for("aws:PrincipalArn"):
                    parts = arn.split(":")
                    if len(parts) > 4 and parts[4].isdigit():
                        cross.add(parts[4])
        tls = None
        if s.effect == "Deny" and P.is_public(s.principals) and C.is_secure_transport_false(s.condition):
            on_b, _ = applicability(s, bucket)
            full_actions = A.expand(s.actions, negate=s.not_action)[0] >= A.ALL_ACTIONS
            tls = "full" if (full_actions and on_b and covers_all_objects(s, bucket)) else "partial"
        never = _never_matches(s, bucket, acts, unknown)

        verb = {"Allow": "allows", "Deny": "denies"}.get(s.effect, "(invalid effect)")
        reading = (f"{s.label} {verb} {_principal_text(s)} to {A.summarize(acts, unknown)} "
                   f"on {_resource_text(s, bucket)}")
        if cond.verdicts:
            reading += " when " + "; ".join(f"{v.operator} {v.key} {v.values}" for v in cond.verdicts)
        reading += "."

        if s.effect == "Deny":
            why = "Deny statements never grant access."
            if tls:
                why += f" This is a deny of insecure transport ({tls} coverage)."
        elif not public_principal:
            why = "Not public: the principal is a named account, role, user or service."
        elif cond.narrowing:
            keys = sorted({v.key for v in cond.verdicts if v.narrowing})
            why = f"Not public: wildcard principal narrowed by fixed {', '.join(keys)}."
        elif not (acts or unknown):
            why = "Not public in practice: it grants no S3 action on this bucket."
        elif not public:
            why = f"Not public in practice: every granted action is denied to everyone by {', '.join(overshadowed)}."
        else:
            why = "Public: wildcard principal"
            if s.not_principal:
                why = "Public: Allow with NotPrincipal grants everyone not listed"
            if cond.verdicts:
                why += " and no condition limits it to fixed values of a narrowing key"
                if cond.weak_keys:
                    why += f" ({', '.join(cond.weak_keys)} is caller-supplied)"
            else:
                why += "; it has no Condition"
            why += "."
        pa.statements.append(StatementAnalysis(
            stmt=s, public_principal=public_principal, cond=cond, public=public, actions=acts,
            unknown_actions=unknown, remaining=remaining if s.effect == "Allow" else set(),
            cross_accounts=cross, never_matches=never, reading=reading, why=why, tls_deny=tls,
            overshadowed_by=overshadowed,
        ))
    return pa


def analyze_export(obj: object, bucket: str) -> PolicyAnalysis:
    try:
        doc = load_document(obj)
    except PolicyError as e:
        return PolicyAnalysis(bucket=bucket, error=str(e))
    return analyze(doc, bucket)


def guess_bucket(doc: dict) -> str:
    """Pick the bucket a standalone policy is about, from its Resource ARNs."""
    names: list[str] = []
    for s in parse_statements(doc):
        for r in s.resources:
            if r.startswith(S3_ARN_PREFIX):
                name = r[len(S3_ARN_PREFIX):].split("/", 1)[0]
                if name and not A.has_wildcard(name):
                    names.append(name)
    if not names:
        return "example-bucket"
    return sorted(set(names), key=lambda n: (-names.count(n), n))[0]
