import stat
import struct
from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from bindwhy.acl import parse, parse_text
from bindwhy.engine import evaluate, permits
from bindwhy.models import (
    AccessRequest,
    Diagnosis,
    FileMetadata,
    MountInfo,
    ProcessIdentity,
)

person = ProcessIdentity(33, 44, (55,), 0)
mount = MountInfo("/data", "/srv")
folder = FileMetadata(
    "/data", 1000, 1000, stat.S_IFDIR | 0o777, acl=(), flags=0, mount=mount
)
file = FileMetadata(
    "/data/item", 33, 55, stat.S_IFREG | 0o600, acl=(), flags=0, mount=mount
)
acl = parse_text(
    "user::rw-\nuser:33:rwx\ngroup::r--\ngroup:55:-wx\nmask::r-x\nother::rwx"
)


def run(op="read", target=file, parent=folder, p=person):
    d = Diagnosis(AccessRequest("app", file.path, op), identity=p)
    evaluate(d, [parent], target)
    return d


@given(st.integers(0, 511), st.integers(1, 7))
def test_owner_precedence(mode, need):
    assert permits(replace(file, mode=stat.S_IFREG | mode), person, need)[0] == (
        mode >> 6 & need == need
    )


@pytest.mark.parametrize(
    "uid,gid,groups,mode,need,caps,result",
    [
        (33, 55, (), 0o077, 4, 0, False),
        (22, 55, (), 0o707, 4, 0, False),
        (22, 44, (55,), 0o040, 4, 0, True),
        (22, 44, (), 0o040, 4, 0, False),
        (22, 44, (), 0o002, 2, 0, True),
        (0, 0, (), 0, 4, 0, False),
        (0, 0, (), 0, 2, 2, True),
        (33, 44, (), 0, 4, 4, True),
        (33, 44, (), 0, 2, 4, False),
        (33, 44, (), 0, 1, 2, False),
        (33, 44, (), 1, 1, 2, True),
        (33, 44, (), 1, 1, 4, False),
        (33, 44, (), 0, 2, 2, True),
        (22, 44, (), 0, 4, 8, False),
    ],
)
def test_dac(uid, gid, groups, mode, need, caps, result):
    assert (
        permits(
            replace(file, mode=stat.S_IFREG | mode),
            ProcessIdentity(uid, gid, groups, caps),
            need,
        )[0]
        == result
    )


@pytest.mark.parametrize(
    "op,target,parent,p,expected",
    [
        ("read", file, folder, person, "PASS"),
        ("read", folder, replace(folder, mode=stat.S_IFDIR | 1), person, "PASS"),
        (
            "read",
            replace(folder, mode=stat.S_IFDIR | 1),
            folder,
            person,
            "OTHER_PERMISSION_DENIED",
        ),
        ("write", file, folder, person, "PASS"),
        ("write", folder, folder, person, "PASS"),
        (
            "write",
            replace(folder, mode=stat.S_IFDIR | 2),
            folder,
            person,
            "OTHER_PERMISSION_DENIED",
        ),
        ("create", None, folder, person, "PASS"),
        ("create", file, folder, person, "TARGET_EXISTS"),
        (
            "create",
            None,
            replace(folder, mode=stat.S_IFDIR | 1),
            person,
            "OTHER_PERMISSION_DENIED",
        ),
        ("read", None, folder, person, "MISSING_TARGET"),
        (
            "read",
            file,
            replace(folder, mode=stat.S_IFDIR | 0o704),
            person,
            "PARENT_TRAVERSAL_DENIED",
        ),
        ("read", file, file, person, "NOT_DIRECTORY"),
        ("read", file, folder, None, "INSUFFICIENT_EVIDENCE"),
        ("exec", file, folder, person, "OWNER_PERMISSION_DENIED"),
        ("exec", replace(file, mode=stat.S_IFREG | 0o700), folder, person, "PASS"),
        ("exec", folder, folder, person, "UNSUPPORTED_EXEC"),
        (
            "exec",
            replace(file, mount=replace(mount, flags=("noexec",))),
            folder,
            person,
            "EXECUTION_DISABLED",
        ),
        (
            "write",
            replace(file, mount=replace(mount, rw=False)),
            folder,
            person,
            "READ_ONLY_MOUNT",
        ),
        ("read", replace(file, mount=replace(mount, rw=False)), folder, person, "PASS"),
        ("read", replace(file, mount=None), folder, person, "MOUNT_UNKNOWN"),
        ("write", replace(file, flags=16), folder, person, "IMMUTABLE_FILE"),
        ("write", replace(file, flags=32), folder, person, "APPEND_ONLY"),
        ("write", replace(file, flags=None), folder, person, "FLAGS_UNAVAILABLE"),
        ("read", replace(file, acl=None), folder, person, "ACL_UNAVAILABLE"),
        ("delete", replace(file, mode=stat.S_IFREG), folder, person, "PASS"),
        ("delete", file, replace(folder, mode=stat.S_IFDIR | 0o1777), person, "PASS"),
        (
            "delete",
            file,
            replace(folder, mode=stat.S_IFDIR | 0o1777),
            replace(person, uid=1000),
            "PASS",
        ),
        (
            "delete",
            file,
            replace(folder, mode=stat.S_IFDIR | 0o1777),
            replace(person, uid=22),
            "STICKY_DIRECTORY_RESTRICTION",
        ),
        (
            "delete",
            file,
            replace(folder, mode=stat.S_IFDIR | 0o1777),
            replace(person, uid=22, caps=8),
            "PASS",
        ),
        ("delete", replace(file, flags=16), folder, person, "IMMUTABLE_FILE"),
        ("delete", folder, folder, person, "UNSUPPORTED_DELETE"),
        ("read", replace(file, mode=stat.S_IFIFO), folder, person, "UNSUPPORTED_FILE"),
    ],
)
def test_operations(op, target, parent, p, expected):
    d = run(op, target, parent, p)
    assert (d.findings[-1].code if d.findings else d.verdict.value) == expected


@pytest.mark.parametrize(
    "uid,gid,need,allowed,cls",
    [
        (33, 44, 2, False, "ACL_MASK_RESTRICTED"),
        (33, 44, 5, True, "NAMED_USER"),
        (1000, 44, 2, True, "OWNER"),
        (34, 1000, 5, False, "GROUP_PERMISSION_DENIED"),
        (34, 1000, 1, True, "GROUP"),
        (34, 1000, 4, True, "GROUP"),
        (34, 22, 7, True, "OTHER"),
    ],
)
def test_acl(uid, gid, need, allowed, cls):
    assert permits(
        replace(file, uid=1000, gid=1000, mode=stat.S_IFREG | 0o657, acl=acl),
        ProcessIdentity(uid, gid, () if gid == 22 else (55,), 0),
        need,
    )[:2] == (allowed, cls)


def binary(entries):
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", e.tag, e.perm, e.id) for e in entries
    )


def test_binary():
    assert parse(binary(acl)) == acl


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"1234",
        binary(acl)[:-1],
        binary(acl[:-1]),
        binary(acl[:4] + acl[5:]),
        binary(acl[:2] + acl[1:]),
        binary((replace(acl[0], perm=8), *acl[1:])),
        binary((replace(acl[0], id=1), *acl[1:])),
        binary((acl[0], replace(acl[1], tag=3), *acl[2:])),
    ],
)
def test_invalid(raw):
    with pytest.raises(ValueError):
        parse(raw)


@pytest.mark.parametrize(
    "text",
    ["default:user::rwx", "mask:1:rwx", "user::xyz", "user:alice:rwx", "other::---"],
)
def test_bad_text(text):
    with pytest.raises(ValueError):
        parse_text(text)


def test_read_search_directory():
    assert permits(replace(folder, mode=stat.S_IFDIR), replace(person, caps=4), 5)[0]
