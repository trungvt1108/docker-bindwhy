"""Run independent filesystem probes inside a disposable Linux image without host mounts."""

import subprocess
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    program = "import pathlib,sys\n"
    for file in sorted((root / "src/bindwhy").glob("*.py")):
        program += f"p=pathlib.Path({file.relative_to(root / 'src').as_posix()!r})\np.parent.mkdir(exist_ok=True)\np.write_bytes({file.read_bytes()!r})\n"
    program += (root / "tests/fixtures/probe.py").read_text()
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-i",
            "-w",
            "/tmp",
            "python:3.12.10-slim-bookworm",
            "python",
            "-",
        ],
        input=program.encode(),
        timeout=90,
        check=True,
    )


if __name__ == "__main__":
    main()
