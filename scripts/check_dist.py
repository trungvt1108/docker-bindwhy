"""Reject unexpected payloads and check release identity without running package code."""

import hashlib
import os
import re
import sys
import tarfile
import zipfile
from configparser import ConfigParser
from email.parser import BytesParser
from pathlib import Path, PurePosixPath


def verify(name, data):
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or ".." in path.parts
        or "\\" in name
        or any(p.startswith(".") for p in path.parts)
    ):
        raise ValueError(name)
    if path.suffix not in {
        ".py",
        ".md",
        ".toml",
        ".tape",
        ".sh",
        ".txt",
        "",
        ".in",
        ".cfg",
    }:
        raise ValueError(name)
    if len(data) > 500000 or re.search(
        rb"(?i)([A-Z]:[\\/]Users[\\/]|/home[/][^/\s]+/|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
        data,
    ):
        raise ValueError(name)
    if not path.suffix and path.name not in {
        "LICENSE",
        "WHEEL",
        "METADATA",
        "RECORD",
        "PKG-INFO",
        "MANIFEST.in",
    }:
        raise ValueError(name)


def audit(folder):
    (wheel,) = folder.glob("*.whl")
    (sdist,) = folder.glob("*.tar.gz")
    if {p.name for p in folder.iterdir()} - {wheel.name, sdist.name, "SHA256SUMS"}:
        raise ValueError("Unexpected distribution file")
    with zipfile.ZipFile(wheel) as z:
        files = {n: z.read(n) for n in z.namelist()}
        if len(files) != len(z.namelist()):
            raise ValueError("Duplicate wheel paths")
        (metadata,) = [n for n in files if n.endswith(".dist-info/METADATA")]
        msg = BytesParser().parsebytes(files[metadata])
        version = msg["Version"]
        if msg["Name"] != "docker-bindwhy" or not re.fullmatch(
            r"\d+\.\d+\.\d+", version
        ):
            raise ValueError("Invalid package identity")
        if (
            os.getenv("GITHUB_REF_TYPE") == "tag"
            and os.environ["GITHUB_REF_NAME"] != "v" + version
        ):
            raise ValueError("Tag differs from wheel")
        runtime = {n for n in files if n.startswith("bindwhy/")}
        source = Path(__file__).resolve().parents[1] / "src"
        if (source / "bindwhy").is_dir() and (
            runtime != {"bindwhy/" + p.name for p in (source / "bindwhy").glob("*.py")}
            or any(files[n] != (source / n).read_bytes() for n in runtime)
        ):
            raise ValueError("Wheel differs from source runtime")
        if (
            msg.get("Requires-Python") != ">=3.10"
            or msg.get("License-Expression") != "MIT"
        ):
            raise ValueError("Unexpected license or Python requirement")
        for name, data in files.items():
            if not (
                name.startswith(("bindwhy/", f"docker_bindwhy-{version}.dist-info/"))
            ):
                raise ValueError(name)
            verify(name, data)
        cfg = ConfigParser()
        cfg.read_string(
            files[metadata.replace("METADATA", "entry_points.txt")].decode()
        )
        if dict(cfg["console_scripts"]) != dict.fromkeys(
            ["bindwhy", "docker-bindwhy"], "bindwhy.cli:main"
        ):
            raise ValueError("Unexpected entry points")
    with tarfile.open(sdist) as t:
        seen = set()
        for member in t:
            if member.isdir():
                continue
            if not member.isfile() or member.size > 500000:
                raise ValueError(member.name)
            prefix, rel = member.name.split("/", 1)
            if prefix != f"docker_bindwhy-{version}" or rel in seen:
                raise ValueError(member.name)
            seen.add(rel)
            if not (
                rel.startswith(
                    (
                        "src/bindwhy/",
                        "src/docker_bindwhy.egg-info/",
                    )
                )
                or rel
                in (
                    "README.md",
                    "LICENSE",
                    "SECURITY.md",
                    "CHANGELOG.md",
                    "CONTRIBUTING.md",
                    "setup.cfg",
                    "pyproject.toml",
                    "MANIFEST.in",
                    "PKG-INFO",
                )
            ):
                raise ValueError(rel)
            data = t.extractfile(member).read()
            verify(rel, data)
            if rel.startswith("src/bindwhy/") and data != files[rel[4:]]:
                raise ValueError(rel)
            if (
                rel == "PKG-INFO"
                and BytesParser().parsebytes(data)["Version"] != version
            ):
                raise ValueError("Version conflict")
    if any("src/" + name not in seen for name in files if name.startswith("bindwhy/")):
        raise ValueError("Source missing")
    for artifact in (wheel, sdist):
        print(hashlib.sha256(artifact.read_bytes()).hexdigest(), "", artifact.name)


if __name__ == "__main__":
    audit(Path(sys.argv[1] if len(sys.argv) > 1 else "dist"))
