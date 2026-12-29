"""Standalone Linux syscall controls on a private disposable filesystem."""

import errno
import os
import struct
import sys
from pathlib import Path

from bindwhy.filesystem import flags, read_acl
from bindwhy.mounts import mount_table


def compare():
    """Compare the DAC engine directly with independent child syscalls on /tmp."""
    import time

    from bindwhy.engine import evaluate
    from bindwhy.identity import credentials
    from bindwhy.models import AccessRequest, Diagnosis, FileMetadata, MountInfo
    from bindwhy.remediation import suggest

    root = Path("/tmp/kernel-cases")
    root.mkdir()
    cases = []

    def observe(path):
        s = path.stat()
        fd = os.open(path, os.O_RDONLY)
        try:
            return FileMetadata(
                str(path),
                s.st_uid,
                s.st_gid,
                s.st_mode,
                read_acl(fd),
                flags(fd)[0],
                MountInfo(str(root), str(root)),
                str(path),
            )
        finally:
            os.close(fd)

    def check(label, path, op, uid=33, groups=(), test_fix=False):
        ready, send = os.pipe()
        pid = os.fork()
        if not pid:
            os.close(send)
            os.setgroups(groups)
            os.setgid(33)
            os.setuid(uid)
            os.read(ready, 1)
            try:
                if op == "delete":
                    os.unlink(path)
                else:
                    fd = os.open(
                        path,
                        {
                            "read": os.O_RDONLY,
                            "write": os.O_WRONLY,
                            "create": os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        }[op],
                        0o600,
                    )
                    os.close(fd)
            except OSError as exc:
                os._exit(exc.errno)
            os._exit(0)
        os.close(ready)
        try:
            for _ in range(1000):
                who = credentials(Path(f"/proc/{pid}/status").read_text(), pid)
                if (
                    who.uid == uid
                    and who.gid == 33
                    and who.groups == groups
                    and not who.caps
                ):
                    break
                time.sleep(0.001)
            else:
                raise RuntimeError("Unexpected live credentials")
            d = Diagnosis(AccessRequest("syscall", str(path), op), identity=who)
            parents = [observe(p) for p in reversed(path.parents)]
            target = observe(path) if path.exists() else None
            failed = evaluate(d, parents, target)
            if test_fix:
                import shlex

                cmd = shlex.split(suggest(d, *failed).command)
                assert cmd == [
                    "sudo",
                    "setfacl",
                    "-n",
                    "-m",
                    "u:33:-w-,m::-w-",
                    "--",
                    str(path),
                ]
        finally:
            os.close(send)
            rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        assert rc in (0, errno.EACCES, errno.EPERM)
        print(
            label,
            errno.errorcode.get(rc, "OK"),
            d.verdict.value,
            [(e.code, e.path) for e in d.blockers],
            flush=True,
        )
        assert d.verdict.value == ("DENIED" if rc else "PASS")
        expected = {
            "F01": "PARENT_TRAVERSAL_DENIED",
            "F02": "OWNER_PERMISSION_DENIED",
            "F03": "ACL_MASK_RESTRICTED",
            "F07-control": "OTHER_PERMISSION_DENIED",
            "F08": "STICKY_DIRECTORY_RESTRICTION",
            "F12": "OTHER_PERMISSION_DENIED",
        }
        assert [b.code for b in d.blockers] == (
            [expected[label]] if label in expected else []
        )
        cases.append(label)

    def acl(path, rights, mask):
        raw = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", tag, perm, ident)
            for tag, perm, ident in [
                (1, 6, 2**32 - 1),
                (2, rights, 33),
                (4, 0, 2**32 - 1),
                (16, mask, 2**32 - 1),
                (32, 0, 2**32 - 1),
            ]
        )
        os.setxattr(path, "system.posix_acl_access", raw)

    data = root / "data"
    data.mkdir()
    os.chown(data, 1000, 1000)
    data.chmod(0o700)
    uploads = data / "uploads"
    uploads.mkdir()
    os.chown(uploads, 33, 33)
    uploads.chmod(0o777)
    check("F01", uploads / "new", "create")
    data.chmod(0o711)
    check("F01-control", uploads / "new", "create")
    item = data / "item"
    item.touch()
    os.chown(item, 33, 1000)
    item.chmod(0o077)
    check("F02", item, "read", groups=(1000,))
    os.chown(item, 1000, 1000)
    acl(item, 7, 5)
    check("F03", item, "write")
    check("F03-control", item, "read")
    os.removexattr(item, "system.posix_acl_access")
    item.chmod(0o040)
    check("F07", item, "read", groups=(1000,))
    check("F07-control", item, "read")
    data.chmod(0o1777)
    check("F08", item, "delete")
    check("F08-owner", item, "delete", uid=1000)
    item.touch()
    item.chmod(0o600)
    check("F12", item, "write", test_fix=True)
    acl(item, 2, 2)
    assert item.stat().st_mode & 7 == 0
    check("F12-after", item, "write")
    print(
        len(cases),
        "kernel comparisons. No Docker inspection or bind mapping exercised.",
    )


def inode_control():
    import fcntl

    obj = Path("/tmp/flag-control")
    obj.touch(mode=0o666)
    with obj.open("rb") as stream:
        original, reason = flags(stream.fileno())
        assert original is not None, reason
        assert not original & 16
        print("F14 clear flag", original & 16)
        try:
            fcntl.ioctl(stream.fileno(), 0x40086602, struct.pack("<Q", original | 16))
        except OSError as error:
            print(
                "F14 immutable setup BLOCKED",
                errno.errorcode.get(error.errno, error.errno),
            )
            return
        try:
            assert flags(stream.fileno())[0] & 16
            try:
                writer = os.open(obj, os.O_WRONLY)
            except OSError as error:
                assert error.errno == errno.EPERM
                print("F14 kernel write EPERM")
            else:
                os.close(writer)
                raise AssertionError("Immutable write allowed")
        finally:
            fcntl.ioctl(stream.fileno(), 0x40086602, struct.pack("<Q", original))


def probe():
    root = Path("/tmp/probe")
    root.mkdir(mode=0o700)
    child = root / "uploads"
    child.mkdir()
    child.chmod(0o777)
    data = child / "item"
    data.write_bytes(b"test")
    data.chmod(0o666)
    (root / "absolute").symlink_to(child)
    (root / "relative").symlink_to("uploads")

    def syscall(path, operation):
        pid = os.fork()
        if not pid:
            os.setgroups([])
            os.setgid(33)
            os.setuid(33)
            try:
                fd = os.open(
                    path,
                    {
                        "read": os.O_RDONLY,
                        "write": os.O_WRONLY,
                        "create": os.O_CREAT | os.O_EXCL,
                    }[operation],
                )
                os.close(fd)
            except OSError as exc:
                os._exit(exc.errno)
            os._exit(0)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])

    with data.open("rb") as f:
        assert read_acl(f.fileno()) == () and flags(f.fileno())[0] is not None
    assert syscall(child / "new", "create") == errno.EACCES
    root.chmod(0o701)
    assert syscall(child / "new", "create") == 0
    raw = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, uid)
        for tag, perm, uid in [
            (1, 6, 2**32 - 1),
            (2, 7, 33),
            (4, 4, 2**32 - 1),
            (16, 5, 2**32 - 1),
            (32, 6, 2**32 - 1),
        ]
    )
    os.setxattr(data, "system.posix_acl_access", raw)
    assert syscall(data, "write") == errno.EACCES
    assert syscall(data, "read") == 0
    with data.open("rb") as f:
        assert read_acl(f.fileno())[1].id == 33
    print(
        os.uname().release,
        sys.version.split()[0],
        "traversal EACCES / create OK / ACL write EACCES / read OK / ioctl OK",
        flush=True,
    )
    table = mount_table(Path("/proc/self/mountinfo").read_text())
    # Exercise the real namespace walker independently of Docker bind classification.
    from contextlib import ExitStack

    from bindwhy.resolver import mount_id, pinned, verify_host, walk

    for name in ("relative", "absolute"):
        with ExitStack() as stack:

            def lookup(path):
                fd = pinned(stack, path)
                assert mount_id(fd) in table
                if os.path.islink(path):
                    return os.readlink("", dir_fd=fd)
                verify_host(path, fd)

            assert walk(str(root / name / "item"), lookup)[1] == str(data)
    print("Linux descriptor checks passed")


if __name__ == "__main__":
    probe()
    compare()
    inode_control()
