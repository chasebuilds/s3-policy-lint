"""Profiles: TOML files that tune which checks run and how severe they are."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")
BUILTIN = ("default", "strict")


class ProfileError(ValueError):
    pass


@dataclass
class Profile:
    name: str = "default"
    account_id: str = ""
    trusted_accounts: list[str] = field(default_factory=list)
    intended_public: list[str] = field(default_factory=list)
    require_kms: bool = False
    require_versioning: bool = True
    require_mfa_delete: bool = False
    require_logging: bool = True
    require_tls_deny: bool = True
    require_bucket_owner_enforced: bool = True
    log_bucket_name_tokens: list[str] = field(default_factory=lambda: ["log", "logs", "audit", "trail"])
    log_bucket_tag_values: list[str] = field(default_factory=lambda: ["logs", "logging", "audit"])
    disabled: list[str] = field(default_factory=list)
    severity: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "trusted_accounts": sorted(self.trusted_accounts),
            "intended_public": sorted(self.intended_public),
            "require_kms": self.require_kms,
            "require_versioning": self.require_versioning,
            "require_mfa_delete": self.require_mfa_delete,
            "require_logging": self.require_logging,
            "require_tls_deny": self.require_tls_deny,
            "require_bucket_owner_enforced": self.require_bucket_owner_enforced,
            "disabled": sorted(self.disabled),
            "severity": dict(sorted(self.severity.items())),
        }


_BOOL_KEYS = ("require_kms", "require_versioning", "require_mfa_delete", "require_logging",
              "require_tls_deny", "require_bucket_owner_enforced")
_LIST_KEYS = ("trusted_accounts", "intended_public", "log_bucket_name_tokens", "log_bucket_tag_values")


def from_dict(data: dict, name: str) -> Profile:
    p = Profile(name=name)
    settings = data.get("settings", {})
    if not isinstance(settings, dict):
        raise ProfileError("[settings] must be a table")
    for k in _BOOL_KEYS:
        if k in settings:
            if not isinstance(settings[k], bool):
                raise ProfileError(f"settings.{k} must be true or false")
            setattr(p, k, settings[k])
    for k in _LIST_KEYS:
        if k in settings:
            v = settings[k]
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ProfileError(f"settings.{k} must be a list of strings")
            setattr(p, k, list(v))
    if "account_id" in settings:
        p.account_id = str(settings["account_id"])
    checks = data.get("checks", {})
    p.disabled = [str(x).upper() for x in checks.get("disabled", [])]
    sev = data.get("severity", {})
    for k, v in sev.items():
        if str(v).lower() not in SEVERITIES:
            raise ProfileError(f"severity.{k} must be one of {', '.join(SEVERITIES)}")
        p.severity[str(k).upper()] = str(v).lower()
    return p


def load(spec: str | None) -> Profile:
    """Load a profile from a file path, or a built-in name ("default", "strict",
    "default.toml")."""
    if not spec:
        spec = "default"
    path = Path(spec)
    if path.is_file():
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        except tomllib.TOMLDecodeError as e:
            raise ProfileError(f"profile {path.name} is not valid TOML: {e}") from e
        return from_dict(data, path.stem)
    stem = path.stem if path.suffix == ".toml" else spec
    if stem in BUILTIN:
        text = resources.files("s3_policy_lint").joinpath("profiles", f"{stem}.toml").read_text(encoding="utf-8")
        return from_dict(tomllib.loads(text), stem)
    raise ProfileError(f"profile not found: {spec} (built-in: {', '.join(BUILTIN)})")
