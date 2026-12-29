"""I/O failure controls are unit tests. The native oracle lives under integration."""

import errno
import json
import os
import stat
import subprocess
from dataclasses import replace
from unittest.mock import patch

import pytest

from bindwhy.cli import diagnose
from bindwhy.engine import evaluate
from bindwhy.filesystem import read_acl
from bindwhy.inspector import environment, policy
from bindwhy.models import (
    AccessRequest,
    Diagnosis,
    FileMetadata,
    InspectionError,
    MountInfo,
    ProcessIdentity,
    Verdict,
)
from bindwhy.remediation import suggest

q = AccessRequest("nextcloud", "/data/post", "write")
person = ProcessIdentity(33, 33, (), 0, 500)
m = MountInfo("/data", "/srv/app")
node = FileMetadata(q.path, 1000, 1000, stat.S_IFREG | 0o666, mount=m)


def test_unobserved_acl():
    d = Diagnosis(replace(q, operation="read"), identity=person)
    evaluate(d, [], node)
    assert d.verdict == Verdict.INCONCLUSIVE and d.findings[0].code == "ACL_UNAVAILABLE"


def test_unobserved_flags():
    d = Diagnosis(q, identity=person)
    evaluate(d, [], replace(node, acl=()))
    assert (
        d.verdict == Verdict.INCONCLUSIVE and d.findings[0].code == "FLAGS_UNAVAILABLE"
    )


def test_parent_fix_respects_leaf_mount():
    d = Diagnosis(q, Verdict.DENIED, identity=person, mount=replace(m, rw=False))
    denied = replace(node, mode=stat.S_IFDIR | 0o700, host="/srv/app", acl=(), flags=0)
    assert not suggest(d, denied, 1).command


def test_enodata():
    with patch.object(
        os, "getxattr", side_effect=OSError(errno.ENODATA, "No attribute"), create=True
    ):
        assert read_acl(12) == ()


@pytest.mark.parametrize(
    "error", [errno.EOPNOTSUPP, errno.EIO, errno.EPERM, errno.EACCES]
)
def test_xattr_failure(error):
    with (
        patch.object(
            os, "getxattr", side_effect=OSError(error, "Cannot inspect"), create=True
        ),
        patch("os.path.isfile", return_value=False),
        pytest.raises(
            PermissionError if error in (errno.EPERM, errno.EACCES) else InspectionError
        ),
    ):
        read_acl(8)


@pytest.mark.parametrize(
    "rc,stderr,data",
    [
        (0, b"", b"user::rwx\ngroup::---\nother::---"),
        (0, b"warning", b""),
        (1, b"", b""),
        (0, b"", b"user::rwx"),
    ],
)
def test_getfacl_boundary(rc, stderr, data):
    with (
        patch.object(
            os,
            "getxattr",
            side_effect=OSError(errno.EOPNOTSUPP, "No xattr"),
            create=True,
        ),
        patch("os.path.isfile", return_value=True),
        patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess([], rc, data, stderr),
        ) as run,
    ):
        if rc or stderr:
            with pytest.raises(InspectionError):
                read_acl(41)
        elif data.count(b":") == 2:
            with pytest.raises(ValueError):
                read_acl(41)
        else:
            assert len(read_acl(41)) == 3
            assert run.call_args.args[0][
                -1
            ] == "/proc/self/fd/41" and run.call_args.kwargs["pass_fds"] == (41,)


@pytest.mark.parametrize(
    "security,system,code",
    [
        (["name=rootless"], "Linux", "UNSUPPORTED_USER_NAMESPACE"),
        (["name=userns"], "Linux", "UNSUPPORTED_USER_NAMESPACE"),
        (["name=selinux"], "Linux", "SELINUX_UNVERIFIED"),
        ([], "Docker Desktop", "UNSUPPORTED_PLATFORM"),
    ],
)
def test_environment_limits(security, system, code, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    with (
        patch("sys.platform", "linux"),
        patch("pathlib.Path.exists", return_value=False),
        patch("pathlib.Path.is_file", return_value=True),
        patch("pathlib.Path.read_text", return_value="6.8.0"),
        patch("bindwhy.inspector.docker", return_value=json.dumps([security, system])),
        pytest.raises(InspectionError) as err,
    ):
        environment()
    assert err.value.code == code


def test_enforcing_selinux(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    with (
        patch("sys.platform", "linux"),
        patch("pathlib.Path.exists", side_effect=[False, True]),
        patch("pathlib.Path.is_file", return_value=True),
        patch("pathlib.Path.read_text", side_effect=["6.8.0", "1"]),
        patch("bindwhy.inspector.docker", return_value='[[],"Linux"]'),
        pytest.raises(InspectionError) as err,
    ):
        environment()
    assert err.value.code == "SELINUX_UNVERIFIED"


@pytest.mark.parametrize(
    "profile,label,unknown",
    [
        ("docker-default", "docker-default (enforce)", False),
        ("local-rule", "local-rule (enforce)", True),
        ("docker-default", "unconfined", False),
        ("docker-default", "custom (enforce)", True),
    ],
)
def test_apparmor(profile, label, unknown):
    d = Diagnosis(q)
    with patch("pathlib.Path.read_text", return_value=label):
        policy(d, 55, profile)
    assert bool(d.findings) == unknown


def test_observer_failure_overrides_stale_blocker():
    def race(d):
        d.verdict = Verdict.DENIED
        d.recommendations.append(
            suggest(
                replace(d, identity=person),
                replace(node, mode=0, flags=0, acl=(), host="/srv/x"),
                2,
            )
        )
        raise InspectionError("PROCESS_CHANGED", "Worker exited.")

    with patch("bindwhy.cli.inspect", side_effect=race):
        obj = diagnose(q)
    assert obj.verdict == Verdict.INCONCLUSIVE and not any(
        r.command for r in obj.recommendations
    )
