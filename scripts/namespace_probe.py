"""Validate namespace resolution on real private binds independently of host inspection."""

import json
import subprocess
import sys
import uuid
from pathlib import Path


def engine(*args):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True, timeout=25
    ).stdout.strip()


def main():
    if sys.argv[1:] not in ([], ["--examples"]):
        raise SystemExit("Usage: python scripts/namespace_probe.py [--examples]")
    root = Path(__file__).resolve().parents[1]
    image = "python:3.12.10-slim-bookworm"
    tag = "bindwhy-probe-" + uuid.uuid4().hex
    if engine("volume", "create", tag) != tag:
        raise ValueError("Unexpected volume")
    container = ""
    try:
        base = engine("volume", "inspect", "--format", "{{.Mountpoint}}", tag)
        if base != "/var/lib/docker/volumes/" + tag + "/_data":
            raise ValueError("Unexpected scratch path")
        engine(
            "run",
            "--rm",
            "--network",
            "none",
            "--mount",
            f"type=volume,src={tag},dst=/prep",
            image,
            "python",
            "-c",
            "import os;os.mkdir('/prep/ro');os.close(os.open('/prep/ro/item',os.O_WRONLY|os.O_CREAT|os.O_EXCL));os.chmod('/prep/ro/item',0o666)",
        )
        mounts = []
        for source, destination, flags in [
            (base, "/data", ""),
            (base, base, ""),
            (base, "/database", ""),
            (base + "/ro", "/data/ro", ",readonly"),
        ]:
            mounts += ["--mount", f"type=bind,src={source},dst={destination}" + flags]
        # Separate, empty PID and network namespaces. Only the probe has ptrace
        # authority to inspect its own UID-changing children on procfs.
        container = engine(
            "create",
            "--network",
            "none",
            "-i",
            "--cap-add",
            "SYS_PTRACE",
            *mounts,
            "-w",
            "/tmp",
            image,
            "python",
            "-",
        )
        config = json.loads(
            engine(
                "container", "inspect", "--format", "{{json .Mounts}}", "--", container
            )
        )
        assert len(config) == 4 and all(entry["Type"] == "bind" for entry in config)
        program = "import pathlib,sys\n"
        for file in sorted((root / "src/bindwhy").glob("*.py")):
            program += f"p=pathlib.Path({file.relative_to(root / 'src').as_posix()!r})\np.parent.mkdir(exist_ok=True)\np.write_bytes({file.read_bytes()!r})\n"
        program += (
            f"observed_mounts={config!r}\nexamples={'--examples' in sys.argv!r}\n"
            + (root / "tests/fixtures/namespace_probe.py").read_text()
        )
        subprocess.run(
            ["docker", "start", "-ai", container],
            input=program.encode(),
            check=True,
            timeout=60,
        )
    finally:
        if container:
            engine("rm", "-f", container)
        engine("volume", "rm", tag)


if __name__ == "__main__":
    main()
