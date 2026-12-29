"""Opt in only on a disposable native Linux runner. All mutations are fixture-local."""

import hashlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest
from fixtures.cases import CASES, expectation, phases

from bindwhy.inspector import environment

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        sys.platform != "linux" or os.getenv("BINDWHY_LAB") != "1",
        reason="Requires opt-in native Linux Docker lab (BINDWHY_LAB=1)",
    ),
]
image = "python:3.12.10-slim-bookworm"
oracle = Path(__file__).parents[1] / "fixtures/oracle.py"


def run(*args, check=True, **options):
    return subprocess.run(
        args, check=check, timeout=90, capture_output=True, text=True, **options
    )


def docker(*args):
    return run("docker", *args).stdout.strip()


def wait_for(fn):
    for _ in range(160):
        if value := fn():
            return value
        time.sleep(0.1)
    pytest.fail("Fixture did not reach the required state")


@pytest.fixture(scope="module", autouse=True)
def native():
    assert os.geteuid() == 0
    environment()
    assert shutil.which("setfacl")
    docker("image", "inspect", "--format", "{{.Id}}", image)


def prepare(root, c):
    uploads = root / "uploads"
    uploads.mkdir()
    os.chown(uploads, 33, 33)
    uploads.chmod(0o777)
    (root / "sub").mkdir()
    file = root / ("item" if "/" in c.item or c.label.startswith("F05") else c.item)
    if c.operation != "create" and file != uploads:
        file.write_bytes(b"#!/bin/sh\nexit 0\n")
        os.chown(file, c.owner, c.group)
        file.chmod(c.mode)
        s = file.stat()
        assert (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) == (
            c.owner,
            c.group,
            c.mode,
        )
    if c.label.startswith("F05"):
        (uploads / "item").write_bytes(b"ok")
        (uploads / "item").chmod(0o644)
        for key, value in {
            "relative": "uploads/item",
            "absolute": "/data/uploads/item",
            "cross": "/database/item",
            "loop": "loop",
            "broken": "missing",
        }.items():
            (root / key).symlink_to(value)
    if c.label in ("F03-mask", "F15-risk"):
        change = "u:33:rwx,m::r-x"
        if c.label == "F15-risk":
            change += ",u:88:rwx"
        run("setfacl", "-m", change, "--", str(file))
        acl = run("getfacl", "-acEn", "--", str(file)).stdout.splitlines()
        assert "user:33:rwx" in acl and "mask::r-x" in acl
    os.chown(root, 1000, 1000)
    root.chmod(c.parent)
    assert stat.S_IMODE(root.stat().st_mode) == c.parent and root.stat().st_uid == 1000
    return file


def fingerprint(root):
    return [
        (
            str(p),
            s.st_dev,
            s.st_ino,
            s.st_uid,
            s.st_gid,
            s.st_mode,
            s.st_ctime_ns,
            s.st_mtime_ns,
            s.st_size,
            s.st_nlink,
            hashlib.sha256(p.read_bytes()).digest()
            if stat.S_ISREG(s.st_mode)
            else os.readlink(p)
            if stat.S_ISLNK(s.st_mode)
            else None,
            sorted(
                (a, os.getxattr(p, a, follow_symlinks=False))
                for a in os.listxattr(p, follow_symlinks=False)
            ),
        )
        for p in [root, *sorted(root.rglob("*"))]
        for s in [p.lstat()]
    ]


@pytest.mark.parametrize("c", CASES, ids=lambda c: c.label)
def test_docker(c):
    pending = []
    lab_case(c, pending)
    assert tuple(row["phase"] for row in pending) == phases(c)
    if os.getenv("BINDWHY_RECORD") == "1":
        folder = Path(os.environ["BINDWHY_EVIDENCE"])
        dest = folder / "records" / (c.label + ".json")
        with dest.open("x", encoding="utf8") as output:
            json.dump(pending, output, allow_nan=False)


def lab_case(c, pending):
    work = Path(os.environ.get("BINDWHY_TMP", "/tmp"))
    with tempfile.TemporaryDirectory(prefix="bindwhy-", dir=work) as tmp:
        root = Path(tmp) / "bind"
        root.mkdir()
        file = prepare(root, c)
        label = c.label
        name = "bindwhy-" + uuid.uuid4().hex
        immutable = label == "F14-set"
        cid = ""

        mounted = False

        try:
            if label == "F16-mount":
                run("mount", "--bind", str(root), str(root))
                mounted = True
                run("mount", "-o", "remount,bind,noexec", str(root))
                assert "noexec" in run(
                    "findmnt", "-T", str(root), "-no", "OPTIONS"
                ).stdout.split(",")
            if immutable:
                result = run("chattr", "+i", str(file), check=False)
                if result.returncode:
                    if os.getenv("BINDWHY_REQUIRE_ALL") == "1":
                        pytest.fail("Cannot set immutable flag")
                    pytest.skip("Cannot set immutable flag on this test filesystem")
                assert "i" in run("lsattr", str(file)).stdout.split()[0]
            path = "/data/" + c.item
            opts = [
                "--mount",
                f"type=bind,src={root},dst=/data"
                + (",readonly" if label.startswith("F06") else ""),
            ]
            if label.startswith("F05"):
                opts += [
                    "--mount",
                    f"type=bind,src={root}/uploads,dst=/data/uploads,readonly",
                    "--mount",
                    f"type=bind,src={root},dst=/database",
                ]
            process = [
                "python",
                "-c",
                oracle.read_text(),
                c.operation,
                path,
                "worker" if label.startswith("F11") else "single",
            ]
            if label.startswith("F09"):
                process = ["python", "-c", "raise SystemExit(1)"]
            cid = docker(
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "none",
                "--user",
                f"{c.uid}:{c.gid}",
                "--cap-drop",
                "ALL",
                *c.options,
                *opts,
                image,
                *process,
            )

            def state():
                return docker("inspect", "--format", "{{.State.Status}}", cid)

            def logs():
                return docker("logs", cid).splitlines()

            def diagnose(*args, **kwargs):
                before = fingerprint(root)
                state_before = (
                    run(
                        "docker",
                        "inspect",
                        "--format",
                        "{{.State.Pid}} {{.State.StartedAt}} {{.RestartCount}}",
                        cid,
                    ).stdout
                    if label != "F09-loop"
                    else ""
                )
                prefix = kwargs.pop("prefix", [])
                start = time.perf_counter()
                result = run(
                    *prefix,
                    sys.executable,
                    "-I",
                    "-m",
                    "bindwhy",
                    name,
                    path,
                    "--" + c.operation,
                    "--json",
                    *args,
                    check=False,
                    **kwargs,
                )
                duration = (time.perf_counter() - start) * 1000
                assert before == fingerprint(root)
                if state_before:
                    assert (
                        state_before
                        == run(
                            "docker",
                            "inspect",
                            "--format",
                            "{{.State.Pid}} {{.State.StartedAt}} {{.RestartCount}}",
                            cid,
                        ).stdout
                    )
                assert result.stderr == "" and result.returncode in (0, 1, 2)
                obj = json.loads(result.stdout)
                if os.getenv("BINDWHY_EXAMPLES") and label in {
                    "F01-parent",
                    "F02-owner",
                    "F03-mask",
                    "F06-write",
                    "F07-yes",
                    "F10-filesystem",
                    "F11-worker",
                    "F12-fix",
                    "F16-mount",
                }:
                    folder = Path(os.environ["BINDWHY_EXAMPLES"])
                    folder.mkdir(exist_ok=True)
                    sample = (
                        folder
                        / f"{label}-{len(pending)}-{len(list(folder.glob(label + '-*.json')))}.json"
                    )
                    with sample.open("x") as out:
                        json.dump(obj, out, indent=2)
                assert result.returncode == obj["exit_code"]
                if label == "F01-parent" and os.environ.get("BINDWHY_EVIDENCE"):
                    from bindwhy.output import safe

                    assert all(safe(f["path"]) == f["path"] for f in obj["findings"])
                return obj, duration

            def validate(phase, obj, ms, observed, reference=None):
                oracle_state, verdict, code, location = expectation(c, phase)
                assert oracle_state == observed, (label, phase, observed)
                assert (
                    obj["verdict"] == verdict
                    and obj["exit_code"]
                    == {"PASS": 0, "DENIED": 1, "INCONCLUSIVE": 2}[verdict]
                ), (label, obj["findings"][:2])
                assert (
                    obj["request"]["operation"] == c.operation
                    and obj["request"]["path"] == path
                )
                actor = obj["identity"]
                if reference:
                    assert actor and (
                        actor["uid"],
                        actor["gid"],
                        actor["groups"],
                        actor["caps"],
                    ) == (
                        reference[0],
                        reference[1],
                        sorted(reference[2]),
                        reference[3],
                    )
                blockers = obj["blockers"]
                if verdict == "DENIED":
                    assert blockers and (blockers[0]["code"], blockers[0]["path"]) == (
                        code,
                        location,
                    ), blockers
                else:
                    assert not blockers
                    if code:
                        assert obj["findings"][0]["code"] == code, obj["findings"]
                    else:
                        assert not obj["findings"]
                cmds = [r["command"] for r in obj["recommendations"] if r["command"]]
                expected_cmd = (
                    label
                    in {
                        "F01-parent",
                        "F02-owner",
                        "F03-mask",
                        "F04-drop",
                        "F07-no",
                        "F10-subject",
                        "F11-worker",
                        "F12-fix",
                        "F15-safe",
                        "F16-noexec",
                    }
                    and verdict == "DENIED"
                )
                assert len(cmds) == int(expected_cmd), (label, cmds)
                if label == "F03-mask":
                    assert shlex.split(cmds[0]) == [
                        "sudo",
                        "setfacl",
                        "-n",
                        "-m",
                        "u:33:rwx,m::rwx",
                        "--",
                        str(file),
                    ]
                if cmds:
                    argv = shlex.split(cmds[0])
                    assert (
                        argv[0] == "sudo"
                        and argv[1] in ("setfacl", "chmod")
                        and argv[-2:]
                        == ["--", str(root if label.startswith("F01") else file)]
                    )
                pending.append(
                    {
                        "case": label,
                        "phase": phase,
                        "operation": c.operation,
                        "oracle": observed,
                        "expected_identity": reference,
                        "observed_identity": [
                            actor["uid"],
                            actor["gid"],
                            actor["groups"],
                            actor["caps"],
                        ]
                        if reference
                        else None,
                        "errno": observed if observed.startswith("E") else None,
                        "expected_verdict": verdict,
                        "verdict": obj["verdict"],
                        "expected_code": code,
                        "actual_code": (blockers or obj["findings"] or [{"code": ""}])[
                            0
                        ]["code"],
                        "expected_path": location,
                        "actual_path": blockers[0]["path"] if blockers else "",
                        "exit": obj["exit_code"],
                        "ms": ms,
                        "remediation": bool(cmds),
                        "read_only": True,
                        "expanded": 0,
                        "verified_fix": phase == "after",
                        "status": "PASS",
                    }
                )

            if label.startswith("F09"):
                wait_for(
                    lambda: (
                        state() == ("exited" if label == "F09-exit" else "restarting")
                    )
                )
                if label == "F09-loop":
                    assert wait_for(
                        lambda: (
                            int(docker("inspect", "--format", "{{.RestartCount}}", cid))
                            >= 7
                            and state() == "restarting"
                        )
                    )
                obj, elapsed = diagnose()
                validate("initial", obj, elapsed, label)
                assert (
                    obj["assumed"] == "33:33"
                    and obj["mount"]["source"] == str(root)
                    and obj["exit_code"] == 2
                )
                assert obj["findings"][0]["code"] == c.code
                return
            identity = json.loads(wait_for(logs)[0])
            uid = 33 if label.startswith("F11") else c.uid
            assert identity[:2] == [uid, uid if label.startswith("F11") else c.gid]
            assert identity[3] == {"F04-control": 2, "F08-cap": 8}.get(label, 0)
            assert (1000 in identity[2]) == (label == "F07-yes" or c.gid == 1000)
            if label in ("F10-process", "F10-filesystem"):
                drop = (
                    "-sys_ptrace"
                    if label == "F10-process"
                    else "-dac_override,-dac_read_search"
                )
                obj, elapsed = diagnose(
                    prefix=["setpriv", "--bounding-set=" + drop, "--"]
                )
                assert (
                    "process metadata"
                    if label == "F10-process"
                    else "filesystem metadata"
                ) in obj["findings"][0]["detail"], obj["findings"]
                validate("initial", obj, elapsed, label)
                return
            if label == "F10-partial":
                obj, elapsed = diagnose(
                    user=65534,
                    group=65534,
                    extra_groups=[],
                    env={
                        **{
                            k: v
                            for k, v in os.environ.items()
                            if not k.startswith(("COVERAGE_", "COV_CORE_"))
                        },
                        "DOCKER_HOST": "unix:///var/run/docker.sock",
                        "DOCKER_CONTEXT": "",
                        "HOME": "/nonexistent",
                    },
                )
                validate("initial", obj, elapsed, label)
                assert "Docker socket" in obj["findings"][0]["detail"], obj["findings"]
                return
            if label == "F13-remote":
                obj, elapsed = diagnose(
                    env={
                        **os.environ,
                        "DOCKER_CONTEXT": "",
                        "DOCKER_HOST": "tcp://127.0.0.1:1",
                    }
                )
                validate("initial", obj, elapsed, label)
                assert obj["exit_code"] == 2 and obj["findings"][0]["code"] == c.code
                return

            def outcome():
                offset = len(logs())
                docker("kill", "--signal", "USR1", cid)
                raw = wait_for(lambda: logs()[offset:] or None)
                result, observed = json.loads(raw[-1])
                assert observed == identity
                return result

            repair = label in ("F12-fix", "F15-safe")
            if repair:
                actual = outcome()
                assert actual == "EACCES"
            if label == "F11-worker":
                ambiguous, ms = diagnose()
                validate("ambiguous", ambiguous, ms, "AMBIGUOUS")
                assert ambiguous["findings"][0]["code"] == "PROCESS_IDENTITY_AMBIGUOUS"
                obj, elapsed = diagnose("--user", "33")
                worker = obj["identity"]["pid"]
                by_pid, by_ms = diagnose("--pid", str(worker))
                assert by_pid["identity"] == obj["identity"]
            else:
                obj, elapsed = diagnose()

            if not repair:
                actual = outcome()
            expected = c.error if c.code else "OK"
            assert actual == expected
            verdict = (
                "INCONCLUSIVE"
                if label in ("F05-loop", "F05-broken")
                else ("DENIED" if c.code else "PASS")
            )
            codes = [f["code"] for f in obj["findings"]]
            if label == "F11-worker":
                validate("user", obj, elapsed, actual, identity)
                validate("pid", by_pid, by_ms, actual, identity)
                count = len(logs())
                docker("kill", "--signal", "USR2", cid)
                assert (
                    json.loads(wait_for(lambda: logs()[count:] or None)[-1])
                    == "WORKER_EXITED"
                )
                gone, latency = diagnose("--pid", str(worker))
                validate("exited", gone, latency, "WORKER_EXITED")
            else:
                validate(phases(c)[0], obj, elapsed, actual, identity)
            assert obj["verdict"] == verdict and (not c.code or c.code in codes), codes
            assert (
                obj["identity"]["uid"] == uid
                and obj["identity"]["caps"] == identity[3]
                and sorted(identity[2]) == obj["identity"]["groups"]
            )
            if obj["blockers"]:
                assert obj["blockers"][0]["path"] == (
                    "/data"
                    if label.startswith(("F01", "F08", "F06-create", "F06-delete"))
                    else path
                )
            if label == "F05-cross":
                assert obj["mount"]["destination"] == "/database"
            if label.startswith("F06") or label == "F15-risk":
                assert not any(r["command"] for r in obj["recommendations"])
            if label in ("F12-fix", "F15-safe"):
                parts = shlex.split(obj["recommendations"][0]["command"])
                assert parts == [
                    "sudo",
                    "setfacl",
                    "-n",
                    "-m",
                    "u:33:-w-,m::-w-",
                    "--",
                    str(file),
                ]
                previous = file.stat().st_mode & 7
                previous_acl = run("getfacl", "-acEn", str(file)).stdout.splitlines()
                assert previous_acl == ["user::rw-", "group::---", "other::---", ""]
                run("setfacl", "-n", "-m", "u:33:-w-,m::-w-", "--", str(file))
                assert (
                    file.stat().st_mode & 7 == previous
                    and "group::---" in run("getfacl", "-acEn", str(file)).stdout
                )
                acl_now = run("getfacl", "-acEn", str(file)).stdout.splitlines()
                assert acl_now == [
                    "user::rw-",
                    "user:33:-w-",
                    "group::---",
                    "mask::-w-",
                    "other::---",
                    "",
                ]
                after, latency = diagnose()
                observed = outcome()
                validate("after", after, latency, observed, identity)
                assert after["exit_code"] == 0 and observed == "OK"
        finally:
            if (
                immutable
                and file.exists()
                and "i" in run("lsattr", str(file)).stdout.split()[0]
            ):
                run("chattr", "-i", str(file))
            try:
                if cid:
                    docker("rm", "-f", cid)
            finally:
                if mounted:
                    run("umount", "--", str(root))
    assert not Path(tmp).exists()
