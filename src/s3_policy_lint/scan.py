"""Combine policy, ACL, Block Public Access and Object Ownership into exposure, then
run the checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import acl as ACL
from . import actions as A
from . import loader as L
from . import policy as POL
from . import principals as P
from .profile import SEVERITIES, Profile

BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# id -> (title, default severity, fix)
CHECKS: dict[str, tuple[str, str, str]] = {
    "S3L001": ("Public object read via bucket policy", "high",
               "Remove the public Allow, or limit it with a fixed aws:SourceVpce, aws:SourceIp or "
               "aws:PrincipalOrgID condition. For websites, serve through CloudFront with origin access control."),
    "S3L002": ("Public object listing via bucket policy", "high",
               "Remove s3:ListBucket from public statements; listing is rarely needed even for public content."),
    "S3L003": ("Public write or configuration change via bucket policy", "critical",
               "Remove the public Allow for write, delete or configuration actions now."),
    "S3L004": ("Public permission change via bucket policy", "critical",
               "Remove public access to PutBucketPolicy, PutBucketAcl, PutObjectAcl and access settings."),
    "S3L005": ("Public read or list via ACL", "high",
               "Remove AllUsers / AuthenticatedUsers grants and set Object Ownership to BucketOwnerEnforced."),
    "S3L006": ("Public write or ACL change via ACL", "critical",
               "Remove WRITE, WRITE_ACP and FULL_CONTROL grants for AllUsers / AuthenticatedUsers."),
    "S3L007": ("Public read of bucket metadata, ACL or policy", "medium",
               "Remove public access to Get* configuration, ACL and policy actions."),
    "S3L008": ("Public grant currently blocked by Block Public Access", "medium",
               "Remove the public grant itself; it becomes live again if Block Public Access is turned off."),
    "S3L009": ("Grant to an account outside the trusted list", "high",
               "Confirm the account should have access; add it to trusted_accounts or remove the grant."),
    "S3L010": ("Public statement relies on a caller-controlled condition", "high",
               "aws:Referer and aws:UserAgent are set by the caller. Use a fixed aws:SourceVpce, "
               "aws:SourceIp or CloudFront origin access control instead."),
    "S3L011": ("No deny of insecure transport", "medium",
               "Add a Deny for Principal * on s3:* over the bucket and bucket/* with Bool aws:SecureTransport false."),
    "S3L012": ("Default encryption missing or weaker than required", "medium",
               "Set default encryption (SSE-KMS where the profile requires it)."),
    "S3L013": ("S3 Bucket Key off with SSE-KMS", "info",
               "Turn on BucketKeyEnabled to cut KMS request volume and cost."),
    "S3L014": ("Versioning not enabled", "medium",
               "Enable versioning so overwritten or deleted objects can be recovered."),
    "S3L015": ("MFA delete not enabled", "low",
               "Enable MFA delete (root user, CLI only) where the profile requires it."),
    "S3L016": ("Server access logging off", "low",
               "Enable server access logging to a dedicated log bucket, or use CloudTrail data events."),
    "S3L017": ("Static website hosting enabled", "medium",
               "Confirm the bucket is meant to serve a website; prefer CloudFront with origin access control."),
    "S3L018": ("CORS allows any origin with write methods", "medium",
               "List the exact origins that need PUT, POST or DELETE instead of *."),
    "S3L019": ("ACLs still enabled (Object Ownership not BucketOwnerEnforced)", "low",
               "Set Object Ownership to BucketOwnerEnforced after moving any needed ACL grants into the policy."),
    "S3L020": ("Bucket-level Block Public Access not fully on", "medium",
               "Turn on all four Block Public Access settings for the bucket."),
    "S3L021": ("Account-level Block Public Access not fully on", "medium",
               "Turn on all four Block Public Access settings for the account (s3control put-public-access-block)."),
    "S3L022": ("Replication to another account", "medium",
               "Confirm the destination account is expected and add it to trusted_accounts."),
    "S3L023": ("Log bucket has no lifecycle rules", "info",
               "Add a lifecycle rule to expire or transition old log objects."),
    "S3L024": ("ACL grant to another AWS account", "medium",
               "Replace ACL grants to other canonical users with bucket policy statements and disable ACLs."),
    "S3L025": ("Service principal without source account or ARN condition", "low",
               "Add aws:SourceAccount or aws:SourceArn to service principal statements (confused-deputy guard)."),
    "S3L030": ("Bucket policy is not valid", "high",
               "Fix the policy JSON; this tool could not evaluate it."),
    "S3L031": ("Duplicate statement Sid", "low", "Give every statement a unique Sid."),
    "S3L032": ("Statement can never match", "low",
               "Fix the Resource ARN (bucket vs bucket/*) or the Action list so the statement does what it says."),
    "S3L033": ("Allow with NotPrincipal", "high",
               "Rewrite as an Allow to named principals; Allow with NotPrincipal grants everyone not listed."),
    "S3L034": ("Allow overshadowed by an unconditional Deny", "info",
               "Remove the dead Allow or narrow the Deny so the intent is clear."),
    "S3L035": ("AWS policy status disagrees with this analysis", "info",
               "Review the policy by hand; this offline evaluation and AWS's own status differ."),
    "S3L036": ("Statement has structural problems", "medium",
               "Fix the statement shape (Effect, Principal, Action, Resource)."),
    "S3L037": ("Export file could not be read", "low",
               "Re-export the file; it is not valid JSON."),
}


@dataclass
class Finding:
    check_id: str
    severity: str
    bucket: str
    evidence: str
    title: str = ""
    fix: str = ""

    def to_dict(self) -> dict:
        return {"check_id": self.check_id, "severity": self.severity, "bucket": self.bucket,
                "title": self.title, "evidence": self.evidence, "fix": self.fix}

    def sort_key(self) -> tuple:
        return (SEV_RANK[self.severity], self.bucket, self.check_id, self.evidence)


@dataclass
class BucketResult:
    name: str
    collected: dict[str, str]
    policy: POL.PolicyAnalysis | None
    acl: ACL.AclAnalysis | None
    bpa_bucket: dict[str, bool] | None
    bpa_effective: dict[str, bool]
    ownership: str | None
    exposure: dict
    controls: dict[str, dict]
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "collected": self.collected,
            "exposure": self.exposure,
            "bpa_bucket": self.bpa_bucket,
            "bpa_effective": self.bpa_effective,
            "ownership": self.ownership,
            "controls": self.controls,
            "policy": self.policy.to_dict() if self.policy else None,
            "acl": self.acl.to_dict() if self.acl else None,
        }


@dataclass
class ScanResult:
    buckets: list[BucketResult]
    findings: list[Finding]
    account_id: str
    bpa_account: dict[str, bool] | None
    profile: Profile
    input_name: str = ""

    def summary(self) -> dict:
        states = [b.exposure["state"] for b in self.buckets]
        sev = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            sev[f.severity] += 1
        return {
            "buckets": len(self.buckets),
            "public": states.count("public"),
            "blocked_by_bpa": states.count("blocked"),
            "private": states.count("private"),
            "findings": len(self.findings),
            "by_severity": sev,
        }

    def to_dict(self) -> dict:
        return {
            "tool": "s3-policy-lint",
            "input": self.input_name,
            "account_id": self.account_id or None,
            "bpa_account": self.bpa_account,
            "profile": self.profile.to_dict(),
            "summary": self.summary(),
            "buckets": [b.to_dict() for b in self.buckets],
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------- helpers ----------

def parse_bpa(ex: L.Export) -> dict[str, bool] | None:
    if ex.status == L.ABSENT:
        return dict.fromkeys(BPA_FLAGS, False)
    if ex.status != L.OK or not isinstance(ex.data, dict):
        return None
    cfg = ex.data.get("PublicAccessBlockConfiguration", ex.data)
    if not isinstance(cfg, dict):
        return None
    return {f: bool(cfg.get(f, False)) for f in BPA_FLAGS}


def effective_bpa(bucket: dict[str, bool] | None, account: dict[str, bool] | None) -> dict[str, bool]:
    """S3 applies the most restrictive combination of bucket and account settings."""
    return {f: bool((bucket or {}).get(f)) or bool((account or {}).get(f)) for f in BPA_FLAGS}


def parse_ownership(ex: L.Export) -> str | None:
    if ex.status == L.ABSENT:
        return "ObjectWriter"  # no ownership controls: legacy default, ACLs enabled
    if ex.status != L.OK or not isinstance(ex.data, dict):
        return None
    rules = (ex.data.get("OwnershipControls") or {}).get("Rules") or []
    for r in rules:
        if isinstance(r, dict) and r.get("ObjectOwnership"):
            return str(r["ObjectOwnership"])
    return None


def is_log_bucket(name: str, tags: dict[str, str], profile: Profile) -> bool:
    tokens = set(re.split(r"[-_.]", name.lower()))
    if tokens & {t.lower() for t in profile.log_bucket_name_tokens}:
        return True
    vals = {v.lower() for v in tags.values()}
    return bool(vals & {t.lower() for t in profile.log_bucket_tag_values})


def _tags(ex: L.Export) -> dict[str, str]:
    if ex.status != L.OK or not isinstance(ex.data, dict):
        return {}
    out = {}
    for t in ex.data.get("TagSet") or []:
        if isinstance(t, dict):
            out[str(t.get("Key", ""))] = str(t.get("Value", ""))
    return out


def _cell(status: str, text: str) -> dict:
    return {"status": status, "text": text}


NOT_COLLECTED = _cell("flat", "n/c")


# ---------- per-bucket scan ----------

def scan_bucket(b: L.BucketExport, account_id: str, bpa_account: dict[str, bool] | None,
                profile: Profile) -> BucketResult:
    name = b.name
    findings: list[Finding] = []
    trusted = {account_id, *profile.trusted_accounts} - {""}

    def add(cid: str, evidence: str, severity: str | None = None) -> None:
        findings.append(Finding(cid, severity or CHECKS[cid][1], name, evidence))

    collected = {cmd: b.get(cmd).status for cmd in L.BUCKET_COMMANDS}
    for cmd in L.BUCKET_COMMANDS:
        ex = b.get(cmd)
        if ex.status == L.INVALID and cmd != "get-bucket-policy":
            add("S3L037", f"{cmd}.json: {ex.error}")

    # --- policy ---
    pex = b.get("get-bucket-policy")
    pa: POL.PolicyAnalysis | None = None
    if pex.status == L.OK:
        pa = POL.analyze_export(pex.data, name)
    elif pex.status == L.INVALID:
        pa = POL.PolicyAnalysis(bucket=name, error=pex.error)
    if pa and pa.error:
        add("S3L030", pa.error)

    # --- ACL, BPA, ownership ---
    aex = b.get("get-bucket-acl")
    aa = ACL.analyze(aex.data) if aex.status == L.OK else None
    bpa_b = parse_bpa(b.get("get-public-access-block"))
    bpa = effective_bpa(bpa_b, bpa_account)
    ownership = parse_ownership(b.get("get-bucket-ownership-controls"))
    acls_disabled = ownership == "BucketOwnerEnforced"

    # --- exposure ---
    effective: list[dict] = []
    blocked: list[dict] = []
    disabled: list[dict] = []
    if pa and not pa.error:
        for sa in pa.public_statements:
            for cat in sorted(sa.categories):
                entry = {"source": "policy", "category": cat, "detail": sa.stmt.label}
                if bpa["RestrictPublicBuckets"]:
                    blocked.append({**entry, "blocked_by": "RestrictPublicBuckets"})
                else:
                    effective.append(entry)
    if aa:
        for g in aa.public_grants:
            for cat in sorted(ACL.PERMISSION_CATEGORIES.get(g.permission, set())):
                entry = {"source": "acl", "category": cat, "detail": f"{g.group} {g.permission}"}
                if acls_disabled:
                    disabled.append({**entry, "blocked_by": "BucketOwnerEnforced"})
                elif bpa["IgnorePublicAcls"]:
                    blocked.append({**entry, "blocked_by": "IgnorePublicAcls"})
                else:
                    effective.append(entry)
    state = "public" if effective else ("blocked" if blocked else "private")
    exposure = {"state": state, "effective": effective, "blocked_by_bpa": blocked,
                "disabled_by_ownership": disabled, "would_be_public_if_bpa_off": blocked}

    intended = name in profile.intended_public

    # --- public policy findings ---
    if pa and not pa.error:
        for sa in pa.public_statements:
            if bpa["RestrictPublicBuckets"]:
                continue
            cats = sa.categories
            label = sa.stmt.label
            if A.READ in cats:
                add("S3L001", f"{label}: {sa.why}", "info" if intended else None)
            if A.LIST in cats:
                add("S3L002", f"{label}: {sa.why}", "info" if intended else None)
            if cats & {A.WRITE, A.CONFIG_WRITE}:
                writes = {a for a in sa.remaining if A.ACTIONS[a][1] in (A.WRITE, A.CONFIG_WRITE)}
                add("S3L003", f"{label} lets anyone {A.summarize(writes)}")
            if A.WRITE_ACP in cats:
                add("S3L004", f"{label} lets anyone change ACLs, the policy or access settings")
            if cats & {A.READ_ACP, A.CONFIG_READ, A.UNKNOWN}:
                extra = f" (unrecognised: {', '.join(sa.unknown_actions)})" if sa.unknown_actions else ""
                add("S3L007", f"{label} exposes bucket metadata or ACL/policy reads{extra}",
                    "info" if intended else None)
        for sa in pa.statements:
            s = sa.stmt
            if sa.public and sa.cond.weak_keys:
                add("S3L010", f"{s.label} uses {', '.join(sa.cond.weak_keys)} as its only limit")
            if s.effect == "Allow" and s.not_principal:
                add("S3L033", f"{s.label} uses NotPrincipal with Allow")
            if sa.never_matches:
                add("S3L032", f"{s.label}: {sa.never_matches}")
            if s.problems:
                add("S3L036", f"{s.label}: {'; '.join(s.problems)}")
            if s.effect == "Allow" and sa.overshadowed_by:
                gone = "fully" if not sa.remaining else "partly"
                add("S3L034", f"{s.label} is {gone} cancelled by {', '.join(sa.overshadowed_by)}")
            untrusted = sorted(a for a in sa.cross_accounts if a not in trusted)
            if untrusted:
                note = ""
                if pa.public and bpa["RestrictPublicBuckets"]:
                    note = " (currently blocked: RestrictPublicBuckets applies because the policy is public)"
                add("S3L009", f"{s.label} grants {A.summarize(sa.actions, sa.unknown_actions)} to account(s) "
                    f"{', '.join(untrusted)}{note}")
            if s.effect == "Allow" and any(p.kind == P.SERVICE for p in s.principals):
                keys = {v.key.lower() for v in sa.cond.verdicts if v.narrowing}
                if not keys & {"aws:sourceaccount", "aws:sourcearn"}:
                    svc = ", ".join(sorted(p.value for p in s.principals if p.kind == P.SERVICE))
                    add("S3L025", f"{s.label} allows {svc} without aws:SourceAccount or aws:SourceArn")
        for sid in pa.duplicate_sids:
            add("S3L031", f"Sid {sid!r} is used more than once")
        status = b.get("get-bucket-policy-status")
        if status.status == L.OK and isinstance(status.data, dict):
            aws_public = (status.data.get("PolicyStatus") or {}).get("IsPublic")
            if isinstance(aws_public, bool) and aws_public != pa.public:
                add("S3L035", f"AWS reports IsPublic={str(aws_public).lower()}, this tool says "
                    f"{'public' if pa.public else 'not public'}")

    # --- public ACL findings ---
    if aa and not acls_disabled and not bpa["IgnorePublicAcls"]:
        for g in aa.public_grants:
            if g.permission in ("WRITE", "WRITE_ACP", "FULL_CONTROL"):
                add("S3L006", f"{g.group} has {g.permission}")
            else:
                add("S3L005", f"{g.group} has {g.permission}", "info" if intended else None)
    if aa and not acls_disabled:
        for g in aa.other_account_grants:
            add("S3L024", f"{g.grantee_type} {g.grantee[:16]}... has {g.permission}")
    if blocked:
        items = sorted({f"{e['source']} {e['detail']} ({A.CATEGORY_LABELS[e['category']]}) via {e['blocked_by']}"
                        for e in blocked})
        add("S3L008", "Would become public if Block Public Access were off: " + "; ".join(items))

    # --- TLS deny ---
    if profile.require_tls_deny and pex.status in (L.OK, L.ABSENT) and not (pa and pa.error):
        tls = pa.tls_deny if pa else None
        if tls != "full":
            add("S3L011", "deny exists but does not cover s3:* on the bucket and all objects" if tls
                else ("no bucket policy" if pex.status == L.ABSENT else "no Deny with aws:SecureTransport false"))

    # --- encryption ---
    eex = b.get("get-bucket-encryption")
    enc_cell = NOT_COLLECTED
    if eex.status == L.ABSENT:
        add("S3L012", f"no default encryption configuration ({eex.code})")
        enc_cell = _cell("bad", "none")
    elif eex.status == L.OK and isinstance(eex.data, dict):
        rules = ((eex.data.get("ServerSideEncryptionConfiguration") or {}).get("Rules")) or []
        rule = rules[0] if rules and isinstance(rules[0], dict) else {}
        algo = str((rule.get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm", ""))
        if not algo:
            add("S3L012", "encryption configuration has no SSEAlgorithm")
            enc_cell = _cell("bad", "none")
        elif algo == "AES256":
            if profile.require_kms:
                add("S3L012", "SSE-S3 (AES256) but the profile requires SSE-KMS")
                enc_cell = _cell("warn", "SSE-S3")
            else:
                enc_cell = _cell("good", "SSE-S3")
        else:
            label = "DSSE-KMS" if "dsse" in algo else "SSE-KMS"
            if not rule.get("BucketKeyEnabled"):
                add("S3L013", f"{label} with BucketKeyEnabled false")
            enc_cell = _cell("good", label)

    # --- versioning ---
    vex = b.get("get-bucket-versioning")
    ver_cell = NOT_COLLECTED
    if vex.status in (L.OK, L.ABSENT):
        data = vex.data if isinstance(vex.data, dict) else {}
        vstatus = str(data.get("Status", "Off"))
        mfa = str(data.get("MFADelete", "Disabled"))
        if vstatus != "Enabled":
            if profile.require_versioning:
                add("S3L014", f"versioning status is {vstatus}")
            ver_cell = _cell("bad" if profile.require_versioning else "flat", vstatus)
        else:
            ver_cell = _cell("good", "on + MFA" if mfa == "Enabled" else "on")
        if profile.require_mfa_delete and mfa != "Enabled":
            add("S3L015", f"MFADelete is {mfa}")

    tags = _tags(b.get("get-bucket-tagging"))
    log_bucket = is_log_bucket(name, tags, profile)

    # --- logging ---
    lex = b.get("get-bucket-logging")
    log_cell = NOT_COLLECTED
    if lex.status in (L.OK, L.ABSENT):
        data = lex.data if isinstance(lex.data, dict) else {}
        target = (data.get("LoggingEnabled") or {}).get("TargetBucket")
        if target:
            log_cell = _cell("good", "on")
        elif log_bucket:
            log_cell = _cell("flat", "off (log bkt)")
        else:
            if profile.require_logging:
                add("S3L016", "no LoggingEnabled block")
            log_cell = _cell("warn", "off")

    # --- website ---
    wex = b.get("get-bucket-website")
    web_cell = NOT_COLLECTED
    if wex.status == L.ABSENT:
        web_cell = _cell("good", "off")
    elif wex.status == L.OK:
        data = wex.data if isinstance(wex.data, dict) else {}
        if data:
            doc = (data.get("IndexDocument") or {}).get("Suffix") or (
                "redirect" if data.get("RedirectAllRequestsTo") else "configured")
            add("S3L017", f"website configuration present (index: {doc})", "info" if intended else None)
            web_cell = _cell("warn", "on")
        else:
            web_cell = _cell("good", "off")

    # --- CORS ---
    cex = b.get("get-bucket-cors")
    cors_cell = NOT_COLLECTED
    if cex.status == L.ABSENT:
        cors_cell = _cell("good", "none")
    elif cex.status == L.OK and isinstance(cex.data, dict):
        risky = []
        for i, r in enumerate(cex.data.get("CORSRules") or []):
            if not isinstance(r, dict):
                continue
            origins = [str(o) for o in r.get("AllowedOrigins") or []]
            methods = {str(m).upper() for m in r.get("AllowedMethods") or []}
            write = sorted(methods & {"PUT", "POST", "DELETE"})
            if "*" in origins and write:
                risky.append(f"rule {i + 1}: origin * with {', '.join(write)}")
        if risky:
            add("S3L018", "; ".join(risky))
            cors_cell = _cell("bad", "* + write")
        else:
            cors_cell = _cell("good", "scoped")

    # --- ownership / ACLs enabled ---
    own_cell = NOT_COLLECTED
    if ownership:
        if ownership != "BucketOwnerEnforced" and profile.require_bucket_owner_enforced:
            add("S3L019", f"ObjectOwnership is {ownership}")
        own_cell = _cell("good" if acls_disabled else "warn",
                         "enforced" if acls_disabled else ownership)

    # --- BPA bucket level ---
    bpa_cell = NOT_COLLECTED
    if bpa_b is not None:
        off = [f for f in BPA_FLAGS if not bpa_b[f]]
        if off:
            covered = [f for f in off if (bpa_account or {}).get(f)]
            sev = "low" if covered == off else None
            note = f" (account level covers {', '.join(covered)})" if covered else ""
            add("S3L020", f"off at bucket level: {', '.join(off)}{note}", sev)
        eff_off = [f for f in BPA_FLAGS if not bpa[f]]
        bpa_cell = (_cell("good", "all on") if not eff_off else
                    _cell("bad" if len(eff_off) == 4 else "warn", f"{4 - len(eff_off)}/4 on"))

    # --- replication ---
    rex = b.get("get-bucket-replication")
    rep_cell = NOT_COLLECTED
    if rex.status == L.ABSENT:
        rep_cell = _cell("flat", "none")
    elif rex.status == L.OK and isinstance(rex.data, dict):
        cfg = rex.data.get("ReplicationConfiguration", rex.data)
        dests = []
        for r in (cfg.get("Rules") if isinstance(cfg, dict) else None) or []:
            if not isinstance(r, dict) or r.get("Status", "Enabled") != "Enabled":
                continue
            d = r.get("Destination") or {}
            acct = str(d.get("Account", "") or "")
            if acct and acct != account_id:
                dests.append((acct, str(d.get("Bucket", ""))))
        rep_cell = _cell("flat", "same account")
        for acct, dest in sorted(set(dests)):
            if acct in trusted:
                add("S3L022", f"replicates to trusted account {acct} ({dest})", "info")
                rep_cell = _cell("good", "trusted acct")
            else:
                add("S3L022", f"replicates to account {acct} ({dest}) not in trusted_accounts")
                rep_cell = _cell("bad", "other acct")

    # --- lifecycle on log buckets ---
    lcx = b.get("get-bucket-lifecycle-configuration")
    lc_cell = NOT_COLLECTED
    if lcx.status == L.ABSENT:
        if log_bucket:
            add("S3L023", "bucket looks like a log bucket (name or tag) and has no lifecycle rules")
        lc_cell = _cell("warn" if log_bucket else "flat", "none")
    elif lcx.status == L.OK:
        n = len((lcx.data or {}).get("Rules") or []) if isinstance(lcx.data, dict) else 0
        lc_cell = _cell("good", f"{n} rule{'s' if n != 1 else ''}")

    # --- matrix cells ---
    exp_cell = {"public": _cell("bad", "public"), "blocked": _cell("warn", "blocked"),
                "private": _cell("good", "private")}[state]
    if pex.status == L.MISSING:
        pol_cell = NOT_COLLECTED
    elif pex.status == L.ABSENT:
        pol_cell = _cell("flat", "none")
    elif pa and pa.error:
        pol_cell = _cell("bad", "invalid")
    elif pa and pa.public:
        pol_cell = _cell("bad", "public")
    else:
        pol_cell = _cell("good", f"{len(pa.statements) if pa else 0} stmt")
    if aa is None:
        acl_cell = NOT_COLLECTED
    elif aa.public_grants:
        acl_cell = _cell("flat" if acls_disabled else ("warn" if bpa["IgnorePublicAcls"] else "bad"),
                         "public grant" + (" (inert)" if acls_disabled else ""))
    else:
        acl_cell = _cell("good", "owner only" if not aa.other_account_grants else "other acct")
    tls_cell = NOT_COLLECTED
    if pex.status in (L.OK, L.ABSENT) and not (pa and pa.error):
        t = pa.tls_deny if pa else None
        cells = {"full": _cell("good", "full"), "partial": _cell("warn", "partial")}
        tls_cell = cells.get(t or "", _cell("bad", "missing"))

    controls = {
        "Exposure": exp_cell, "Policy": pol_cell, "ACL": acl_cell, "BPA": bpa_cell, "Ownership": own_cell,
        "Encryption": enc_cell, "Versioning": ver_cell, "Logging": log_cell, "Website": web_cell,
        "CORS": cors_cell, "TLS deny": tls_cell, "Replication": rep_cell, "Lifecycle": lc_cell,
    }

    return BucketResult(name=name, collected=collected, policy=pa, acl=aa, bpa_bucket=bpa_b,
                        bpa_effective=bpa, ownership=ownership, exposure=exposure, controls=controls,
                        findings=findings)


def resolve_account_id(account: L.AccountExport, profile: Profile, override: str = "") -> str:
    if override:
        return override
    if profile.account_id:
        return profile.account_id
    ident = account.get("get-caller-identity")
    if ident.status == L.OK and isinstance(ident.data, dict):
        return str(ident.data.get("Account", "") or "")
    return ""


def finalize(findings: list[Finding], profile: Profile) -> list[Finding]:
    out = []
    for f in findings:
        if f.check_id in profile.disabled:
            continue
        title, _, fix = CHECKS[f.check_id]
        f.title, f.fix = title, fix
        if f.check_id in profile.severity:
            f.severity = profile.severity[f.check_id]
        out.append(f)
    return sorted(out, key=Finding.sort_key)


def scan_exports(buckets: list[L.BucketExport], account: L.AccountExport, profile: Profile,
                 account_id: str = "", input_name: str = "") -> ScanResult:
    acct = resolve_account_id(account, profile, account_id)
    bpa_account = parse_bpa(account.get("get-public-access-block"))
    results = [scan_bucket(b, acct, bpa_account, profile) for b in sorted(buckets, key=lambda x: x.name)]
    findings: list[Finding] = [f for r in results for f in r.findings]
    if bpa_account is not None:
        off = [f for f in BPA_FLAGS if not bpa_account[f]]
        if off:
            evidence = f"off at account level: {', '.join(off)}"
            findings.append(Finding("S3L021", CHECKS["S3L021"][1], "(account)", evidence))
    findings = finalize(findings, profile)
    for r in results:
        r.findings = [f for f in findings if f.bucket == r.name]
    return ScanResult(results, findings, acct, bpa_account, profile, input_name)


def scan_dir(path: str, profile: Profile, account_id: str = "") -> ScanResult:
    from pathlib import Path

    buckets, account = L.load_dir(path)
    return scan_exports(buckets, account, profile, account_id, Path(path).resolve().name)


def fails(result: ScanResult, threshold: str | None) -> bool:
    if not threshold or threshold == "none":
        return False
    limit = SEV_RANK[threshold]
    return any(SEV_RANK[f.severity] <= limit for f in result.findings)
