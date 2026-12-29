"""Measure interpreter plus CLI version startup outside the project directory."""

import platform
import statistics
import subprocess
import sys
import tempfile
import time


def main():
    samples = []
    with tempfile.TemporaryDirectory() as cwd:
        for _ in range(30):
            start = time.perf_counter()
            result = subprocess.run(
                [sys.executable, "-m", "bindwhy", "--version"],
                capture_output=True,
                check=True,
                cwd=cwd,
            )
            samples.append((time.perf_counter() - start) * 1000)
    print(
        platform.system(),
        platform.release(),
        platform.machine(),
        platform.python_version(),
        result.stdout.decode().strip(),
        len(samples),
        f"median {statistics.median(samples):.2f} ms p95 {sorted(samples)[28]:.2f} ms",
    )


if __name__ == "__main__":
    main()
