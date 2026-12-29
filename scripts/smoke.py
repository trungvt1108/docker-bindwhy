"""Install both archives separately and exercise each alias outside the checkout."""

import json
import os
import subprocess
import tempfile
import venv
from pathlib import Path


def smoke(archive, base):
    env = base / archive.suffix[1:]
    venv.create(env, with_pip=True)
    scripts = env / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / "python"

    def call(*cmd, expected=0, env_override=False):
        r = subprocess.run(
            cmd,
            cwd=base,
            text=True,
            capture_output=True,
            check=False,
            timeout=150,
            env={
                **{
                    k: v
                    for k, v in os.environ.items()
                    if k not in ("PYTHONPATH", "PYTHONHOME")
                },
                **(
                    {"DOCKER_HOST": "tcp://127.0.0.1:1", "DOCKER_CONTEXT": ""}
                    if env_override
                    else {}
                ),
            },
        )
        if r.returncode != expected:
            raise RuntimeError(
                f"Unexpected {r.returncode} from {cmd[0]}: {r.stderr[-300:]}"
            )
        return r.stdout

    call(python, "-m", "pip", "install", "--no-deps", archive)
    version = call(
        python, "-I", "-c", "import bindwhy; print(bindwhy.__version__)"
    ).strip()
    origin = Path(
        call(python, "-I", "-c", "import bindwhy;print(bindwhy.__file__)").strip()
    ).resolve()
    if not origin.is_relative_to(env.resolve()):
        raise RuntimeError("Import resolved outside the clean environment.")
    assert (
        call(python, "-I", "-m", "bindwhy", "--version").strip() == "BindWhy " + version
    )
    installed = call(
        python,
        "-I",
        "-c",
        "from importlib.metadata import version;print(version('docker-bindwhy'))",
    ).strip()
    if installed != version:
        raise RuntimeError("Metadata and import disagree")
    for exe in ("bindwhy", "docker-bindwhy"):
        binary = scripts / (exe + (".exe" if os.name == "nt" else ""))
        assert "container" in call(binary, "--help")
        assert call(binary, "--version").strip() == "BindWhy " + version
        obj = json.loads(
            call(
                binary,
                "nextcloud",
                "/data/uploads",
                "--write",
                "--json",
                expected=2,
                env_override=True,
            )
        )
        assert obj["exit_code"] == 2 and obj["version"] == version
    print(archive.name, version, "import, help, version, isolated diagnosis OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for suffix in ("whl", "tar.gz"):
            (file,) = Path("dist").resolve().glob("*." + suffix)
            smoke(file, Path(tmp))
