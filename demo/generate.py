"""Regenerate demo/exports from the synthetic generator in s3_policy_lint.demo.

    python demo/generate.py
    s3-policy-lint scan demo/exports --trusted-accounts 444455556666

All bucket names, account ids and canonical ids are fake.
"""

import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from s3_policy_lint import demo  # noqa: E402

if __name__ == "__main__":
    out = HERE / "exports"
    if out.exists():
        shutil.rmtree(out)
    demo.write_exports(out)
    print(f"wrote demo/exports ({len(demo.build())} buckets)")
