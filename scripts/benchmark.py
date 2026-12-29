"""Build one private, fresh acceptance bundle and independently validate its contents."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import uuid
import zipfile
from importlib.metadata import distribution
from pathlib import Path

from evidence import ROOT, catalog, inventory, require, seal, sha
from timing import IMAGE, collect


def inspect_wheel(wheel):
    import bindwhy

    path = Path(bindwhy.__file__).resolve()
    pkg = distribution("docker-bindwhy")
    direct = json.loads(pkg.read_text("direct_url.json") or "{}")
    require(
        direct.get("archive_info", {}).get("hashes", {}).get("sha256") == sha(wheel),
        "Installed wheel does not match the release artifact",
    )
    require(
        path.is_relative_to(Path(sys.prefix).resolve())
        and not path.is_relative_to(ROOT / "src"),
        "Unexpected import origin",
    )
    require(pkg.version == bindwhy.__version__, "Version drift")
    with zipfile.ZipFile(wheel) as dist:
        names = [n for n in dist.namelist() if n.startswith("bindwhy/")]
        require(
            set(names)
            == {"bindwhy/" + src.name for src in (ROOT / "src/bindwhy").glob("*.py")},
            "Runtime module inventory differs",
        )
        for n in names:
            require(
                dist.read(n)
                == (path.parent / Path(n).name).read_bytes()
                == (ROOT / "src" / n).read_bytes(),
                "Stale source, wheel or installation",
            )
    return bindwhy.__version__


def run(root, wheel):
    from bindwhy.inspector import environment

    environment()
    require(
        not os.environ.get("PYTEST_ADDOPTS") and not os.environ.get("PYTEST_PLUGINS"),
        "External pytest options are not allowed",
    )
    require(
        sys.platform == "linux" and os.geteuid() == 0,
        "Use a disposable native Linux lab",
    )
    version = inspect_wheel(wheel)

    def read(*cmd):
        return subprocess.check_output(
            cmd, timeout=45, text=True, stderr=subprocess.DEVNULL
        ).strip()

    run_id = uuid.uuid4().hex
    folder = root.resolve() / run_id
    folder.mkdir(mode=0o700, parents=True)
    print("Evidence:", folder, flush=True)
    (folder / "records").mkdir()

    def save(name, data):
        with (folder / name).open("x") as file:
            json.dump(data, file, indent=2)

    save(
        "manifest.json",
        {
            "format": 1,
            "run": run_id,
            "cases": catalog(),
            "source_sha256": inventory(),
            "version": version,
            "wheel_sha256": sha(wheel),
            "installed_sha256": sha(wheel),
        },
    )
    save(
        "environment.json",
        {
            "os": platform.freedesktop_os_release()["PRETTY_NAME"],
            "kernel": platform.release(),
            "cpu": next(
                (
                    l.split(":", 1)[1].strip()
                    for l in Path("/proc/cpuinfo").read_text().splitlines()
                    if l.startswith("model name")
                ),
                platform.machine(),
            ),
            "vcpus": os.cpu_count(),
            "python": platform.python_version(),
            "engine": read("docker", "version", "--format", "{{.Server.Version}}"),
            "image": read("docker", "image", "inspect", "--format", "{{.Id}}", IMAGE),
            "filesystem": read(
                "findmnt", "-no", "FSTYPE", "-T", os.environ["BINDWHY_TMP"]
            ),
        },
    )
    env = {
        **os.environ,
        "BINDWHY_LAB": "1",
        "BINDWHY_RECORD": "1",
        "BINDWHY_EXAMPLES": str(folder.parent.parent / ("examples-" + run_id)),
        "BINDWHY_REQUIRE_ALL": "1",
        "BINDWHY_EVIDENCE": str(folder),
    }
    test = [
        sys.executable,
        "-I",
        "-m",
        "pytest",
        "-o",
        "addopts=",
        "-m",
        "integration",
        "tests/integration",
        "--junitxml=" + str(folder / "junit.xml"),
        "--cov=bindwhy",
        "--cov-report=xml:" + str(folder / "coverage.xml"),
        "--tb=short",
        "-vv",
        "-ra",
    ]
    try:
        with (folder / "commands.log").open("x") as log:
            print(
                "python -I -m pytest tests/integration -m integration (strict)",
                file=log,
                flush=True,
            )
            result = subprocess.run(test, cwd=ROOT, env=env, check=False, timeout=2400)
            print(f"pytest exit {result.returncode}", file=log, flush=True)
            if result.returncode:
                raise ValueError("Integration gate failed")
            from evidence import junit

            junit(folder / "junit.xml")
            print(
                "Independent CLI timing, one warm-up plus 30 observations per class",
                file=log,
                flush=True,
            )
            collect(folder)
            print("timing exit 0", file=log)
        require(
            inventory()
            == json.loads((folder / "manifest.json").read_text())["source_sha256"],
            "Source changed during execution",
        )
        print(json.dumps(seal(folder), indent=2))
    except BaseException:
        (folder / "INVALID").write_text(
            "Incomplete native evidence. Preserve for analysis and rerun in a fresh directory.\n"
        )
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=ROOT / "local_verification/runs")
    args = parser.parse_args()
    run(args.out, args.wheel.resolve())
