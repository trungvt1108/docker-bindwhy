import json
from dataclasses import replace
from unittest.mock import patch

import pytest

from bindwhy.identity import credentials, select, validate_map
from bindwhy.inspector import configuration, environment, processes
from bindwhy.models import (
    AccessRequest,
    Diagnosis,
    InspectionError,
    MountInfo,
    ProcessIdentity,
)
from bindwhy.mounts import closest, effective, host_path, mount_table
from bindwhy.resolver import validate_path, walk

request = AccessRequest("web", "/data/x")
master = ProcessIdentity(0, 0, (), 2, 101)
worker = ProcessIdentity(33, 33, (20,), 0, 102)
mounts = [
    MountInfo("/data", "/srv"),
    MountInfo("/data/uploads", "/other"),
    MountInfo("/data/uploads/private", "/safe"),
]


def test_filesystem_ids():
    p = credentials(
        "Pid: 11\nState: S\nUid: 0 1 2 3\nGid: 4 5 6 7\nGroups: 11 8\nCapEff: 000a", 11
    )
    assert (p.uid, p.gid, p.groups, p.caps) == (3, 7, (8, 11), 10)


@pytest.mark.parametrize(
    "value", ["", "0 100000 65536", "0 0 1", "0 0 100\n100 200 20"]
)
def test_bad_maps(value):
    with pytest.raises(InspectionError):
        validate_map(value)


def test_initial_map():
    validate_map("         0 0 4294967295\n")


@pytest.mark.parametrize(
    "other",
    [
        master,
        replace(worker, groups=()),
        replace(worker, caps=2),
        replace(worker, gid=3),
    ],
)
def test_ambiguous(other):
    with pytest.raises(InspectionError, match="--pid"):
        select(request, [worker, other])


@pytest.mark.parametrize("user,pid", [(None, 102), ("33", None), ("33:33", None)])
def test_select(user, pid):
    assert select(replace(request, user=user, pid=pid), [master, worker]) == worker


def test_no_match():
    with pytest.raises(InspectionError):
        select(replace(request, user="33:20"), [worker])


def test_same_credentials():
    assert select(request, [worker, replace(worker, pid=105)]) == worker


@pytest.mark.parametrize("pid", [999, -1])
def test_membership(pid):
    with (
        patch("bindwhy.inspector.pid_rows", return_value=[["101"]]),
        pytest.raises(InspectionError),
    ):
        processes("a" * 64, 101, replace(request, pid=pid))


@pytest.mark.parametrize(
    "state,user,expected",
    [
        ("created", "0:0", "0:0"),
        ("exited", "33", "33"),
        ("restarting", "www-data", ""),
        ("dead", "", ""),
    ],
)
def test_partial(state, user, expected):
    raw = json.dumps(
        [
            "a" * 64,
            "/web",
            state,
            0,
            user,
            [{"Destination": "/data", "Source": "/host", "Type": "bind", "RW": True}],
            "",
            "",
        ]
    )
    d = Diagnosis(request)
    with patch("bindwhy.inspector.docker", return_value=raw):
        assert configuration(d)[0] == 0
    assert (
        d.assumed == expected
        and d.mount.source == "/host"
        and d.verdict.value == "INCONCLUSIVE"
    )


@pytest.mark.parametrize(
    "path,source",
    [
        ("/data", "/srv"),
        ("/database", None),
        ("/data/", "/srv"),
        ("/data/uploads/private/t", "/safe"),
        ("/data/uploads/other", "/other"),
    ],
)
def test_component(path, source):
    m = closest(path, mounts)
    assert (m.source if m else None) == source


@pytest.mark.parametrize(
    "path,result",
    [
        ("/data/r", "/data/x"),
        ("/data/a", "/storage/v1"),
        ("/data/a/../z", "/storage/z"),
        ("/data/r/..", "/data"),
        ("/../../x", "/x"),
        ("//data//x/", "/data/x"),
        ("/data/out", "/storage/v1"),
        ("/data/self", "/data"),
    ],
)
def test_links(path, result):
    links = {
        "/data/r": "x",
        "/data/a": "/storage/v1",
        "/data/out": "../storage/v1",
        "/data/self": ".",
    }
    assert walk(path, links.get)[1] == result


@pytest.mark.parametrize("target", ["/x", "x", "/a/../x", "\x1b"])
def test_loops(target):
    with pytest.raises(InspectionError):
        walk("/x", lambda p: target if p == "/x" else None)


def test_delete_link():
    with pytest.raises(InspectionError):
        walk("/a", lambda p: "b", True)


@pytest.mark.parametrize(
    "path", ["", "x", "/a\x00", "/a\n", "/" + "x" * 256, "/x" * 3000]
)
def test_invalid_path(path):
    with pytest.raises(InspectionError):
        validate_path(path)


@pytest.mark.parametrize(
    "fs", ["cifs", "nfs", "9p", "virtiofs", "fuse.sshfs", "proc", "ntfs3"]
)
def test_fs(fs):
    with pytest.raises(InspectionError):
        effective("/data", 9, {9: MountInfo("/data", "", filesystem=fs)}, mounts)


def test_mountinfo():
    table = mount_table(
        r"9 1 8:1 /foo /data\040space ro,noexec shared:5 - ext4 /dev/x rw"
    )
    m = effective(
        "/data space/test", 9, table, [MountInfo("/data space", "/srv/data", rw=False)]
    )
    assert (
        not m.rw
        and "noexec" in m.flags
        and host_path("/data space/test", m) == "/srv/data/test"
    )


@pytest.mark.parametrize(
    "kind,rw,path",
    [("volume", True, "/data"), ("bind", False, "/data"), ("bind", True, "/data/sub")],
)
def test_mount_conflict(kind, rw, path):
    with pytest.raises(InspectionError):
        effective(
            path,
            1,
            {1: MountInfo(path, "", filesystem="ext4")},
            [MountInfo("/data", "/srv", kind, rw)] if path == "/data" else mounts,
        )


@pytest.mark.parametrize(
    "endpoint", ["ssh://example", "tcp://example", "unix:///run/user/1000/docker.sock"]
)
def test_remote(endpoint, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", endpoint)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    with patch("sys.platform", "linux"), pytest.raises(InspectionError):
        environment()


def test_create_via_existing_link():
    def lookup(path):
        if path == "/data/release":
            return "/storage/current"
        if path == "/storage/current/new":
            raise FileNotFoundError(path)

    assert walk("/data/release/new", lookup, create=True) == (
        ["/", "/data", "/", "/storage", "/storage/current"],
        "/storage/current/new",
    )


def test_create_exclusive_rejects_dangling_leaf():
    with pytest.raises(InspectionError, match="symbolic link"):
        walk(
            "/data/link", lambda p: "absent" if p == "/data/link" else None, create=True
        )


def test_create_missing_parent():
    def absent(path):
        raise FileNotFoundError(path)

    with pytest.raises(FileNotFoundError):
        walk("/gone/new", absent, create=True)


def test_engine_mount_order_is_not_a_process_change():
    mounts = [
        {"Destination": path, "Source": "/host", "Type": "bind", "RW": True}
        for path in ("/data/uploads", "/data", "/database")
    ]

    def snapshot(entries):
        response = json.dumps(["a" * 64, "/web", "running", 101, "33", entries, "", ""])
        with patch("bindwhy.inspector.docker", return_value=response):
            return configuration(Diagnosis(request))

    assert snapshot(mounts) == snapshot(mounts[::-1])
    altered = [dict(mounts[0], RW=False), *mounts[1:]]
    assert snapshot(mounts) != snapshot(altered)
