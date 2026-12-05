# s3-policy-lint

Offline Amazon S3 bucket exposure auditor: reads the JSON the AWS CLI exports for each bucket and tells you what is public, what Block Public Access is holding back, and what to fix.

![Overview of the demo report (light theme)](docs/overview-light.png)

It evaluates bucket policies (principals, wildcard actions, resources, conditions), bucket ACLs, bucket and account Block Public Access, and Object Ownership from scratch, with the Python standard library only. It never calls AWS and never reads credentials. The demo data is synthetic.

## Quickstart

```bash
pip install .                      # or: python -m pip install -e .
s3-policy-lint demo                # writes synthetic exports + report.html to ./s3-policy-lint-demo
s3-policy-lint scan s3-exports --trusted-accounts 444455556666 --format html -o report.html
s3-policy-lint scan s3-exports --profile strict --format sarif -o s3.sarif --fail-on high
s3-policy-lint explain s3-exports/example-corp-website/get-bucket-policy.json
s3-policy-lint checks              # list every check
```

Formats: `text` (default), `json`, `csv`, `sarif` (SARIF-like 2.1.0 JSON with logical bucket locations) and `html` (one self-contained file, no network requests). `--fail-on <severity>` exits 1 when any finding is at or above that severity.

### Collecting the exports (your step, with your own credentials)

The tool only reads files. Run something like this yourself in a shell that is already signed in to the account you want to audit, with read-only permissions:

```bash
out=s3-exports
mkdir -p "$out/_account"
aws sts get-caller-identity > "$out/_account/get-caller-identity.json"
acct=$(aws sts get-caller-identity --query Account --output text)
aws s3control get-public-access-block --account-id "$acct" > "$out/_account/get-public-access-block.json" \
  || echo '{"Error":{"Code":"NoSuchPublicAccessBlockConfiguration"}}' > "$out/_account/get-public-access-block.json"

cmds="get-bucket-policy get-bucket-acl get-public-access-block get-bucket-ownership-controls
get-bucket-encryption get-bucket-versioning get-bucket-logging get-bucket-website get-bucket-cors
get-bucket-lifecycle-configuration get-bucket-replication get-bucket-policy-status get-bucket-tagging"

for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text); do
  mkdir -p "$out/$b"
  for cmd in $cmds; do
    if ! aws s3api "$cmd" --bucket "$b" > "$out/$b/$cmd.json" 2> "$out/$b/$cmd.err"; then
      code=$(grep -o '([A-Za-z]*)' "$out/$b/$cmd.err" | head -1 | tr -d '()')
      case "$code" in
        AccessDenied|"") rm -f "$out/$b/$cmd.json" ;;               # not collected
        *) printf '{"Error":{"Code":"%s"}}\n' "$code" > "$out/$b/$cmd.json" ;;  # not configured
      esac
    fi
    rm -f "$out/$b/$cmd.err"
  done
done
```

Layout rules:

* `<dir>/<bucket>/<command>.json`, one file per command, or `<dir>/<bucket>.json` holding `{"<command>": <output>, ...}`.
* `<dir>/_account/get-public-access-block.json` (from `aws s3control get-public-access-block`) and `get-caller-identity.json` are optional; `--account-id` also sets the owner account.
* A missing file is reported as **not collected** and never counted as a failure. A file holding `{"Error": {"Code": "..."}}`, or an empty file, means the command ran and that configuration does not exist (for example `NoSuchBucketPolicy`).
* `get-bucket-policy` output keeps the policy as a JSON string inside JSON; the tool decodes both layers. Files with a UTF-8 BOM (PowerShell redirection) are fine.

## Checks

| ID | Default severity | Check |
| --- | --- | --- |
| S3L001 | high | Public object read via bucket policy |
| S3L002 | high | Public object listing via bucket policy |
| S3L003 | critical | Public write or configuration change via bucket policy |
| S3L004 | critical | Public permission change via bucket policy |
| S3L005 | high | Public read or list via ACL |
| S3L006 | critical | Public write or ACL change via ACL |
| S3L007 | medium | Public read of bucket metadata, ACL or policy |
| S3L008 | medium | Public grant currently blocked by Block Public Access (would become public if BPA were off) |
| S3L009 | high | Grant to an account outside the trusted list |
| S3L010 | high | Public statement relies on a caller-controlled condition (aws:Referer, aws:UserAgent) |
| S3L011 | medium | No deny of insecure transport (`aws:SecureTransport` false) |
| S3L012 | medium | Default encryption missing, or SSE-S3 where the profile requires KMS |
| S3L013 | info | S3 Bucket Key off with SSE-KMS |
| S3L014 | medium | Versioning not enabled (profile: `require_versioning`) |
| S3L015 | low | MFA delete not enabled (profile: `require_mfa_delete`, off by default) |
| S3L016 | low | Server access logging off (skipped for buckets that look like log buckets) |
| S3L017 | medium | Static website hosting enabled |
| S3L018 | medium | CORS allows any origin with write methods |
| S3L019 | low | ACLs still enabled (Object Ownership not BucketOwnerEnforced) |
| S3L020 | medium | Bucket-level Block Public Access not fully on (low when the account level covers it) |
| S3L021 | medium | Account-level Block Public Access not fully on |
| S3L022 | medium | Replication to another account (info when the account is trusted) |
| S3L023 | info | Log bucket (by name token or tag) has no lifecycle rules |
| S3L024 | medium | ACL grant to another AWS account |
| S3L025 | low | Service principal without aws:SourceAccount or aws:SourceArn |
| S3L030 | high | Bucket policy is not valid |
| S3L031 | low | Duplicate statement Sid |
| S3L032 | low | Statement can never match (object actions on the bucket ARN, or the reverse, or another bucket) |
| S3L033 | high | Allow with NotPrincipal |
| S3L034 | info | Allow overshadowed by an unconditional Deny |
| S3L035 | info | AWS `get-bucket-policy-status` disagrees with this analysis |
| S3L036 | medium | Statement has structural problems (Effect, Principal, Action, Resource) |
| S3L037 | low | Export file could not be read |

Profiles are TOML (`default` and `strict` are built in; copy `src/s3_policy_lint/profiles/default.toml`). They set `trusted_accounts`, `intended_public` (public read on these drops to info; public write never does), the `require_*` switches, log-bucket name tokens and tag values, `[checks] disabled` and `[severity]` overrides.

## How "public" is decided

The rules follow the "The meaning of public" section of the S3 User Guide page [Blocking public access to your Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html).

**ACLs.** A bucket ACL is public if it grants anything to the `AllUsers` or `AuthenticatedUsers` group ([ACL overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)). `READ` means list, `WRITE` means create, overwrite and delete objects, `READ_ACP`/`WRITE_ACP` read and change the ACL, `FULL_CONTROL` is all four. `LogDelivery` grants are not public.

**Policies.** A statement is public when it is an `Allow`, its principal is `"*"` or `{"AWS": "*"}` (they behave the same, see [Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)) or it uses `NotPrincipal`, it grants at least one S3 action on this bucket after `Action`/`NotAction` wildcard matching and `Resource`/`NotResource` matching (bucket ARN for bucket actions, `bucket/*` style ARNs for object actions), and no condition narrows it. Unconditional `Deny` statements for `"*"` subtract the actions they cover.

A condition **narrows** a wildcard principal only when it limits one of these keys to fixed values (no `*`, no `?`, no `${...}` policy variable):

| Key | Notes |
| --- | --- |
| `aws:SourceIp` | every CIDR must be /8 or longer for IPv4, /32 or longer for IPv6 (broader ranges count as public per the AWS note) |
| `aws:SourceArn` | |
| `aws:SourceVpc` | |
| `aws:SourceVpce` | |
| `aws:SourceOwner` | |
| `aws:SourceAccount` | |
| `aws:userid` | a `ROLEID:*` pattern is accepted |
| `s3:DataAccessPointArn` | a wildcard in the access point name is accepted when the account id is fixed |
| `s3:DataAccessPointAccount` | |
| `aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:PrincipalArn` | this tool's reading of "an AWS principal, user, role, or service principal (e.g. aws:PrincipalOrgID)" |

Operator rules ([condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html), [single vs multivalued keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html)):

* Narrowing operators: `StringEquals`, `StringEqualsIgnoreCase`, `StringLike`, `ArnEquals`, `ArnLike`, `IpAddress` (only with `aws:SourceIp`).
* Never narrowing: negated operators (`StringNotEquals`, `ArnNotLike`, `NotIpAddress`, ...), any `...IfExists` operator (true when the key is missing), `ForAllValues:` (true when the key is missing or empty), `Null`, `Bool`, numeric and date operators.
* `ForAnyValue:` with a narrowing operator still narrows (false when the key is missing) but is reported with a caveat, because AWS advises against set operators on single-valued keys.
* `aws:Referer` and `aws:UserAgent` are sent by the caller; a public statement that relies on them is flagged S3L010.

**Effective exposure** combines the two with Block Public Access and Object Ownership:

* Bucket and account BPA flags are combined with OR (S3 applies the most restrictive mix).
* `IgnorePublicAcls` stops public ACL grants; `RestrictPublicBuckets` stops a public policy (and cross-account access through it). Those grants show as **blocked by BPA** and as "would become public if BPA were off".
* `BlockPublicAcls` and `BlockPublicPolicy` only reject new public ACLs and policies; they do not hide grants that already exist.
* Object Ownership `BucketOwnerEnforced` disables ACLs, so ACL grants are inert and are not listed as latent.

Each bucket ends up **public**, **blocked** (public grants exist but BPA holds them) or **private**. The HTML report has four views: overview, findings (severity filter and search), a bucket matrix and a policy explainer that reads each statement in plain English.

![Findings view (dark theme)](docs/findings-dark.png)

## Sample output

```text
$ s3-policy-lint scan demo/exports --trusted-accounts 444455556666
s3-policy-lint 0.1.0  profile=default  account=111122223333
buckets: 18  public: 5  blocked by BPA: 3  private: 10
findings: critical=1  high=9  medium=21  low=6  info=4

== example-corp-legacy-assets  [blocked]
   BLOCKED acl: list objects (AllUsers READ) by IgnorePublicAcls
   BLOCKED acl: read ACLs and policy (AuthenticatedUsers READ_ACP) by IgnorePublicAcls
   MEDIUM   S3L008 Public grant currently blocked by Block Public Access
            Would become public if Block Public Access were off: acl AllUsers READ (list objects) via IgnorePublicAcls; ...
   MEDIUM   S3L020 Bucket-level Block Public Access not fully on
            off at bucket level: BlockPublicPolicy, RestrictPublicBuckets
   LOW      S3L019 ACLs still enabled (Object Ownership not BucketOwnerEnforced)
            ObjectOwnership is ObjectWriter
```

```text
$ s3-policy-lint explain demo/exports/example-corp-org-share/get-bucket-policy.json
Policy for bucket example-corp-org-share: PUBLIC
Insecure-transport deny: full

[1] Sid 'OrgOnly' allows anyone (Principal *) to read objects (1 action) on all objects when StringEquals aws:PrincipalOrgID ['o-exampleorgid'].
    verdict: not public. Not public: wildcard principal narrowed by fixed aws:PrincipalOrgID.
[2] Sid 'AllValuesOrg' allows anyone (Principal *) to list objects (1 action) on the bucket itself when ForAllValues:StringEquals aws:PrincipalOrgID ['o-exampleorgid'].
    verdict: PUBLIC. Public: wildcard principal and no condition limits it to fixed values of a narrowing key.
    condition ForAllValues:StringEquals aws:PrincipalOrgID: does not narrow. ForAllValues:StringEquals is true when aws:PrincipalOrgID is missing or empty
```

The demo (`demo/exports`, regenerated by `python demo/generate.py`) has 18 synthetic buckets: a public website, a public ACL held back by BPA, a public-write ACL, a cross-account share, a Referer-only "protection", a VPC endpoint restriction, an `IfExists` trap, KMS with and without Bucket Key, an unencrypted scratch bucket, a log bucket, a CORS wildcard, cross-account replication, a broken policy, hygiene problems, `NotPrincipal`, a policy blocked by `RestrictPublicBuckets`, an organization-scoped share, and a partial export. `docs/report.html` is the demo report; `python docs/screenshot.py` rebuilds it and the screenshots with headless Edge or Chrome.

## Honest limits

* This is an offline approximation of how AWS evaluates bucket access, built from the public documentation. It can disagree with AWS; when `get-bucket-policy-status` is exported, disagreements are reported (S3L035). Treat findings as leads to confirm, not as AWS's verdict.
* No service control policies (SCPs), resource control policies (RCPs), permission boundaries, session policies or IAM identity policies are evaluated. A grant this tool calls cross-account still needs an identity policy on the other side.
* Access points, Object Lambda access points and Multi-Region Access Points are not evaluated beyond what the bucket policy says (for example `s3:DataAccessPointArn` conditions). Organization-level BPA policies are not read; only bucket and account settings.
* Object-level ACLs are not read; only the bucket ACL.
* Conditions are evaluated statically: the tool decides whether a condition narrows a wildcard principal, not whether a given request would match. Conditional `Deny` statements (other than the TLS deny) are not credited as removing public access.
* The S3 action catalog is a curated subset. An unrecognised literal `s3:` action in a public statement is still treated as public, as AWS does.
* The demo data is synthetic: bucket names, account ids (AWS documentation placeholder style) and canonical ids are made up.
* Not affiliated with or endorsed by Amazon Web Services.

## Development

```bash
PYTHONPATH=src python -m pytest
python -m ruff check .
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14.

## Related projects

- [iam-policy-lab](https://github.com/chasebuilds/iam-policy-lab): offline AWS IAM policy evaluator
- [tf-plan-lint](https://github.com/chasebuilds/tf-plan-lint): Terraform plan auditor

## License

MIT, see [LICENSE](LICENSE). Source: https://github.com/chasebuilds/s3-policy-lint
