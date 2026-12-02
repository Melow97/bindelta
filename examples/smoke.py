"""Compile two synthetic releases and verify the resulting section diff."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.parse_args()

with tempfile.TemporaryDirectory() as temp:
    before, after = (Path(temp) / name for name in ("before", "after"))
    for binary, message in [(before, "Release A"), (after, "Release B with new copy")]:
        subprocess.run(
            [os.environ.get("CC", "cc"), "-O2", f'-DBUILD_MESSAGE="{message}"',
             str(root / "examples/hello.c"), "-o", str(binary)],
            check=True,
        )
    command = [sys.executable, str(root / "bindelta.py"), "diff", str(before), str(after), "--json", "--check"]
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode != 1:
        raise SystemExit(f"Expected a changed build (exit 1): {result.stderr}")
    report = json.loads(result.stdout)
    changed = [row["name"] for row in report["changes"]]
    expected = {"ELF": ".rodata", "Mach-O": "__TEXT,__cstring"}
    if expected.get(report["after"]["format"]) not in changed:
        raise SystemExit(f"Expected message section change: {changed}")
    print(f"{report['after']['format']} release diff verified. Changed sections: {', '.join(changed)}")
