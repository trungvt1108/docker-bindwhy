"""Validate repository-relative links, live help flags and the captured transcript."""

import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
readme = (root / "README.md").read_text(encoding="utf8")
for name in [*root.glob("*.md"), *root.glob("docs/**/*.md")]:
    for link in re.findall(r"\]\(([^)#]+)", name.read_text(encoding="utf8")):
        if not link.startswith("https://") and not (name.parent / link).exists():
            raise ValueError(f"{name.name}: {link}")
help_text = subprocess.check_output(
    [sys.executable, "-m", "bindwhy", "--help"], text=True
)
for flag in (
    "--read",
    "--write",
    "--create",
    "--delete",
    "--exec",
    "--user",
    "--pid",
    "--json",
    "--plain",
):
    assert flag in readme and flag in help_text, flag
if sys.platform == "win32":
    sample = subprocess.run(
        [
            sys.executable,
            "-m",
            "bindwhy",
            "nextcloud",
            "/data/uploads",
            "--write",
            "--plain",
        ],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "COLUMNS": "80"},
    )
    assert sample.returncode == 2 and not sample.stderr
    assert sample.stdout.strip() in readme, sample.stdout
print("Documentation links, flags and platform-specific transcript checks passed.")
