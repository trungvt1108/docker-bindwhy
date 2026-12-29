"""Independent cold CLI samples on a private local Docker fixture."""

import cProfile
import json
import math
import pstats
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

IMAGE = "python:3.12.10-slim-bookworm"


def stats(samples):
    if not samples:
        return None
    data = sorted(samples)
    return {
        "n": len(data),
        "min": data[0],
        "median": statistics.median(data),
        "p90": data[math.ceil(0.90 * len(data)) - 1],
        "p95": data[math.ceil(0.95 * len(data)) - 1],
        "max": data[-1],
    }


def profile_stages(name, path, verdict):
    """Separate in-process profile, excluded from the cold CLI series."""
    from bindwhy.cli import diagnose
    from bindwhy.models import AccessRequest

    profiler = cProfile.Profile()
    observed = profiler.runcall(diagnose, AccessRequest(name, path))
    if observed.verdict.value != verdict:
        raise ValueError("Unexpected profiling control")
    totals = {}
    for (file, _, symbol), entry in pstats.Stats(profiler).stats.items():
        if Path(file).parent.name == "bindwhy" and symbol in {
            "environment",
            "configuration",
            "processes",
            "resolve",
        }:
            totals[symbol] = entry[3] * 1000
    return totals


def collect(dest):
    import resource

    from bindwhy.inspector import environment

    environment()
    root = Path(dest)
    root.mkdir(exist_ok=True)
    cid = ""
    with tempfile.TemporaryDirectory(prefix="bindwhy-timing-") as tmp:
        target = Path(tmp) / "data"
        target.mkdir()
        for item, mode in [("open", 0o444), ("private", 0)]:
            file = target / item
            file.touch()
            file.chmod(mode)
        name = "bindwhy-" + uuid.uuid4().hex

        def docker(*args):
            return subprocess.run(
                ["docker", *args],
                capture_output=True,
                text=True,
                check=True,
                timeout=90,
            ).stdout.strip()

        try:
            cid = docker(
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--user",
                "33:33",
                "--mount",
                f"type=bind,src={target},dst=/data",
                IMAGE,
                "python",
                "-c",
                "import time;time.sleep(5400)",
            )
            with (root / "timing.jsonl").open("x") as log:
                for verdict, leaf in (
                    ("PASS", "open"),
                    ("DENIED", "private"),
                    ("INCONCLUSIVE", "absent"),
                ):
                    path = "/data/" + leaf
                    stages = profile_stages(name, path, verdict)
                    for i in range(31):
                        cmd = [
                            sys.executable,
                            "-I",
                            "-m",
                            "bindwhy",
                            name,
                            path,
                            "--read",
                            "--json",
                        ]
                        start = time.perf_counter_ns()
                        result = subprocess.run(
                            cmd, capture_output=True, timeout=80, check=False
                        )
                        elapsed = (time.perf_counter_ns() - start) / 1e6
                        obj = json.loads(result.stdout)
                        assert (
                            obj["verdict"] == verdict
                            and obj["identity"]["uid"] == 33
                            and result.returncode == obj["exit_code"]
                            and not result.stderr
                        )
                        if i:
                            print(
                                json.dumps(
                                    {
                                        "verdict": verdict,
                                        "sample": i,
                                        "ms": elapsed,
                                        "profile_ms": stages if i == 1 else None,
                                        "peak_child_kib": resource.getrusage(
                                            resource.RUSAGE_CHILDREN
                                        ).ru_maxrss,
                                    }
                                ),
                                file=log,
                                flush=True,
                            )
                    print(verdict, "complete", flush=True)
            print(
                "Peak child RSS (KiB, includes fixture tools)",
                resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
            )
        finally:
            if cid:
                docker("rm", "-f", cid)


if __name__ == "__main__":
    collect(sys.argv[1])
