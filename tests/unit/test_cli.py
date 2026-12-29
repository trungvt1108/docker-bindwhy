import json
import shlex
import stat
import subprocess
import sys
from dataclasses import replace
from unittest.mock import patch

import pytest

from bindwhy.acl import parse_text
from bindwhy.cli import diagnose, main
from bindwhy.inspector import docker
from bindwhy.models import (
    AccessRequest,
    Diagnosis,
    FileMetadata,
    InspectionError,
    MountInfo,
    ProcessIdentity,
    Verdict,
)
from bindwhy.output import document, human
from bindwhy.remediation import suggest

q = AccessRequest("app", "/data", "write")
p = ProcessIdentity(33, 33, (), 0, 100)
d = Diagnosis(q, Verdict.DENIED, p, operation="write")
f = FileMetadata(
    "/data",
    1000,
    1000,
    stat.S_IFDIR | 0o700,
    acl=(),
    flags=0,
    mount=MountInfo("/data", "/srv"),
    host="/srv",
)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["app"],
        ["-x", "/"],
        ["", "/"],
        ["app", ""],
        ["app", "rel"],
        ["a;id", "/"],
        ["app", "/a", "--read", "--write"],
        ["app", "/a", "--plain"],
        ["app", "/a", "--pid", "-1"],
        ["app", "/a", "--pid", "bad"],
        ["app", "/a", "--user", "-1"],
        ["app", "/", "--user", "42:"],
        ["app", "/", "--user", "4294967295"],
        ["app", "/", "--user", "10:20", "--pid", "2"],
        ["app", "/data/..", "--create"],
        ["app", "/data/./", "--delete"],
        ["app", "/\x1b[31m"],
    ],
)
def test_json_error(args, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["bindwhy", *args, "--json"])
    assert main() == 2
    streams = capsys.readouterr()
    data = json.loads(streams.out)
    assert (
        not streams.err
        and "\x1b" not in streams.out
        and data["exit_code"] == 2
        and data["verdict"] == "INCONCLUSIVE"
    )


@pytest.mark.parametrize(
    "v,code", [(Verdict.PASS, 0), (Verdict.DENIED, 1), (Verdict.INCONCLUSIVE, 2)]
)
def test_schema(v, code):
    obj = document(replace(d, verdict=v))
    assert obj["schema_version"] == "1.0" and obj["exit_code"] == code
    assert set(obj) == {
        "schema_version",
        "version",
        "exit_code",
        "request",
        "verdict",
        "identity",
        "mount",
        "evidence",
        "findings",
        "blockers",
        "recommendations",
        "limitations",
        "container_id",
        "state",
        "assumed",
        "operation",
    }
    assert set(obj["identity"]) == {
        "uid",
        "gid",
        "groups",
        "caps",
        "pid",
        "uids",
        "gids",
    }


@pytest.mark.parametrize(
    "exc,code",
    [
        (PermissionError(), "INSPECTOR_ACCESS_DENIED"),
        (RuntimeError("SECRET"), "INSUFFICIENT_EVIDENCE"),
        (subprocess.TimeoutExpired("SECRET", 1), "TIMEOUT"),
        (InspectionError("PROCESS_CHANGED", "Retry."), "PROCESS_CHANGED"),
    ],
)
def test_boundary(exc, code):
    with patch("bindwhy.cli.inspect", side_effect=exc):
        result = diagnose(q)
    assert result.verdict == Verdict.INCONCLUSIVE and result.findings[0].code == code
    assert "SECRET" not in json.dumps(document(result))


@pytest.mark.parametrize(
    "stderr,code",
    [
        (b"permission denied", PermissionError),
        (b"no such object", InspectionError),
        (b"failed", InspectionError),
    ],
)
def test_docker_failure(stderr, code):
    with (
        patch("os.path.isfile", return_value=True),
        patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, b"", stderr + b" SECRET"),
        ) as proc,
        pytest.raises(code) as exc,
    ):
        docker("container", "inspect", "--", "test")
    assert "SECRET" not in str(exc.value)
    assert proc.call_args.kwargs.get("shell", False) is False


def test_missing_docker():
    with patch("os.path.isfile", return_value=False), pytest.raises(InspectionError):
        docker("info")


@pytest.mark.parametrize(
    "host",
    [
        "/srv/it's $a",
        "/srv/a b",
        "/srv/; rm -rf",
        "/srv/--opt",
        "/srv/$(touch b)",
        "/srv/\u0022x",
    ],
)
def test_command(host):
    fix = suggest(d, replace(f, host=host), 1)
    assert shlex.split(fix.command) == [
        "sudo",
        "setfacl",
        "-n",
        "-m",
        "u:33:--x,m::--x",
        "--",
        host,
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"host": "/\n"},
        {"host": "relative"},
        {"host": "/x/../y"},
        {"mount": None},
        {"mount": replace(f.mount, rw=False)},
        {"flags": None},
        {"flags": 16},
        {"acl": None},
        {"mode": 0o4600},
        {"mode": stat.S_IFREG, "links": 2},
    ],
)
def test_unsafe(change):
    assert not suggest(d, replace(f, **change), 1).command


def test_owner():
    assert (
        suggest(d, replace(f, uid=33, mode=0o400), 6).command
        == "sudo chmod u+w -- /srv"
    )


def test_mask_side_effect():
    entries = parse_text(
        "user::rwx\nuser:33:rwx\nuser:88:rwx\ngroup::---\nmask::r-x\nother::---"
    )
    assert not suggest(d, replace(f, acl=entries), 2).command


def test_named_preserved():
    entries = parse_text("user::rwx\nuser:33:r-x\ngroup::---\nmask::r-x\nother::---")
    assert "u:33:rwx,m::rwx" in suggest(d, replace(f, acl=entries), 2).command


def test_assumed():
    assert not suggest(replace(d, identity=None), f, 1).command


@pytest.mark.parametrize(
    "plain,tty,no_color,ansi",
    [
        (True, True, False, False),
        (False, False, False, False),
        (False, True, True, False),
        (False, True, False, True),
    ],
)
def test_terminal(plain, tty, no_color, ansi, monkeypatch):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
    monkeypatch.setenv("TERM", "xterm")
    if no_color:
        monkeypatch.setenv("NO_COLOR", "")
    else:
        monkeypatch.delenv("NO_COLOR", raising=False)
    output = human(replace(d, state="a\x1b]0;bad\x07"), plain)
    assert (
        ("\x1b[" in output) == ansi
        and "\x1b]" not in output
        and output.endswith("No files or permissions were modified.")
    )


def test_real_non_tty():
    proc = subprocess.run(
        [sys.executable, "-m", "bindwhy", "app", "bad"],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 2 and not proc.stderr and b"\x1b" not in proc.stdout


def test_docker_zero_exit_permission_error():
    with (
        patch("os.path.isfile", return_value=True),
        patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                [],
                0,
                b"[null, null]",
                b"permission denied while trying to connect to the Docker daemon socket",
            ),
        ),
        pytest.raises(PermissionError),
    ):
        docker(
            "info", "--format", "[{{json .SecurityOptions}},{{json .OperatingSystem}}]"
        )
