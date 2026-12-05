"""Load exported AWS CLI JSON for each bucket.

Layout A: <dir>/<bucket>/<command>.json        (one file per command)
Layout B: <dir>/<bucket>.json                   ({"<command>": <output>, ...})
Account:  <dir>/_account/get-public-access-block.json and get-caller-identity.json,
          or <dir>/_account.json with those keys.

A file that is missing means "not collected". A file holding {"Error": {"Code": "..."}}
(or an empty file) means the command ran and the configuration does not exist.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

BUCKET_COMMANDS = (
    "get-bucket-policy",
    "get-bucket-acl",
    "get-public-access-block",
    "get-bucket-ownership-controls",
    "get-bucket-encryption",
    "get-bucket-versioning",
    "get-bucket-logging",
    "get-bucket-website",
    "get-bucket-cors",
    "get-bucket-lifecycle-configuration",
    "get-bucket-replication",
    "get-bucket-policy-status",
    "get-bucket-tagging",
)
ACCOUNT_COMMANDS = ("get-public-access-block", "get-caller-identity")
# Optional exports: never reported as "not collected".
OPTIONAL_COMMANDS = ("get-bucket-policy-status", "get-bucket-tagging")

OK, MISSING, ABSENT, INVALID = "ok", "not collected", "not configured", "invalid"


@dataclass
class Export:
    status: str
    data: object = None
    code: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        d = {"status": self.status}
        if self.code:
            d["code"] = self.code
        if self.error:
            d["error"] = self.error
        return d


@dataclass
class BucketExport:
    name: str
    files: dict[str, Export] = field(default_factory=dict)

    def get(self, cmd: str) -> Export:
        return self.files.get(cmd, Export(MISSING))


@dataclass
class AccountExport:
    files: dict[str, Export] = field(default_factory=dict)

    def get(self, cmd: str) -> Export:
        return self.files.get(cmd, Export(MISSING))


def classify(value: object) -> Export:
    if isinstance(value, dict) and isinstance(value.get("Error"), dict):
        return Export(ABSENT, code=str(value["Error"].get("Code", "NotConfigured")))
    if value is None:
        return Export(ABSENT, code="Empty")
    return Export(OK, data=value)


def parse_text(text: str) -> Export:
    if not text.strip():
        return Export(ABSENT, code="Empty")
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        return Export(INVALID, error=f"not valid JSON: {e.msg} at line {e.lineno} column {e.colno}")
    return classify(value)


def read_file(path: Path) -> Export:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        return Export(INVALID, error=f"unreadable: {type(e).__name__}")
    return parse_text(text)


def _load_combined(path: Path, commands: tuple[str, ...]) -> dict[str, Export]:
    ex = read_file(path)
    if ex.status != OK or not isinstance(ex.data, dict):
        return {}
    return {c: classify(ex.data[c]) for c in commands if c in ex.data}


def load_dir(root: str | Path) -> tuple[list[BucketExport], AccountExport]:
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"input directory not found: {root.name}")
    buckets: dict[str, BucketExport] = {}
    for p in sorted(root.iterdir(), key=lambda q: q.name):
        if p.name.startswith((".", "_")):
            continue
        if p.is_file() and p.suffix.lower() == ".json":
            b = buckets.setdefault(p.stem, BucketExport(p.stem))
            for cmd, ex in _load_combined(p, BUCKET_COMMANDS).items():
                b.files.setdefault(cmd, ex)
        elif p.is_dir():
            b = buckets.setdefault(p.name, BucketExport(p.name))
            for cmd in BUCKET_COMMANDS:
                f = p / f"{cmd}.json"
                if f.is_file():
                    b.files[cmd] = read_file(f)
    account = AccountExport()
    adir = root / "_account"
    if adir.is_dir():
        for cmd in ACCOUNT_COMMANDS:
            f = adir / f"{cmd}.json"
            if f.is_file():
                account.files[cmd] = read_file(f)
    afile = root / "_account.json"
    if afile.is_file():
        for cmd, ex in _load_combined(afile, ACCOUNT_COMMANDS).items():
            account.files.setdefault(cmd, ex)
    return [buckets[k] for k in sorted(buckets)], account
