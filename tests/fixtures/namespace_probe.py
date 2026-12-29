"""Use live child credentials and kernel outcomes on disposable binds, without daemon access inside."""

import errno
import math
import os
import shlex
import statistics
import struct
import time
from pathlib import Path

from bindwhy.identity import credentials
from bindwhy.models import AccessRequest, Diagnosis, InspectionError, MountInfo
from bindwhy.mounts import mount_table
from bindwhy.resolver import resolve


def compare(mappings):
    durations = []
    data = Path("/data")
    binds = [
        MountInfo(i["Destination"], i["Source"], i["Type"], i["RW"]) for i in mappings
    ]

    def control(case, path, op, reason="", uid=33, groups=(), lookup_error=None):
        read, write = os.pipe()
        child = os.fork()
        if not child:
            os.close(write)
            os.setgroups(groups)
            os.setgid(33)
            os.setuid(uid)
            os.read(read, 1)
            try:
                if op == "exec":
                    os.execv(path, [str(path)])
                if op == "delete":
                    os.unlink(path)
                else:
                    fd = os.open(
                        path,
                        {
                            "read": os.O_RDONLY,
                            "create": os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                            "write": os.O_WRONLY,
                        }[op],
                        0o600,
                    )
                    os.close(fd)
            except OSError as error:
                os._exit(error.errno)
            os._exit(0)
        os.close(read)
        try:
            for _ in range(1000):
                who = credentials(Path(f"/proc/{child}/status").read_text(), child)
                if (
                    who.uid == uid
                    and who.gid == 33
                    and who.groups == groups
                    and who.caps == 0
                ):
                    break
                time.sleep(0.001)
            else:
                raise RuntimeError("Child credentials changed")
            diagnosis = Diagnosis(
                AccessRequest("namespace", str(path), op), identity=who, operation=op
            )
            mounts = mount_table(Path(f"/proc/{child}/mountinfo").read_text())
            try:
                t0 = time.perf_counter_ns()
                resolve(diagnosis, child, mounts, binds)
            except InspectionError as exc:
                diagnosis.unknown(exc.code, str(exc))
        finally:
            elapsed = time.perf_counter_ns()
            os.close(write)
            rc = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        durations.append((elapsed - t0) / 1e6)
        codes = [f.code for f in diagnosis.findings]
        print(
            case,
            errno.errorcode.get(rc, "OK"),
            diagnosis.verdict.value,
            codes,
            flush=True,
        )
        if lookup_error:
            assert (
                rc == lookup_error
                and diagnosis.verdict.value == "INCONCLUSIVE"
                and reason in codes
            )
        elif reason:
            assert (
                rc in (errno.EPERM, errno.EACCES, errno.EROFS)
                and diagnosis.verdict.value == "DENIED"
                and reason in codes
            )
        else:
            assert rc == 0 and diagnosis.verdict.value == "PASS"
        if diagnosis.blockers:
            location = "/data" if case in ("F01", "F08") else str(path)
            assert diagnosis.blockers[0].path == location
        if globals().get("examples") and case in {
            "F01",
            "F03",
            "F12-before",
            "F12-after",
            "F05-broken",
        }:
            import json

            from bindwhy.output import document, human

            print(human(diagnosis, True))
            if case == "F03":
                print(json.dumps(document(diagnosis)))
        return diagnosis

    def write_acl(path, user, mask, second=False):
        rows = [(1, 6, 0xFFFFFFFF), (2, user, 33)]
        if second:
            rows.append((2, 7, 88))
        rows.extend([(4, 0, 0xFFFFFFFF), (16, mask, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF)])
        os.setxattr(
            path,
            "system.posix_acl_access",
            struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *r) for r in rows),
        )

    os.chown(data, 1000, 1000)
    uploads = data / "uploads"
    uploads.mkdir()
    os.chown(uploads, 33, 33)
    uploads.chmod(0o777)
    data.chmod(0o700)
    first = control("F01", uploads / "new", "create", "PARENT_TRAVERSAL_DENIED")
    assert first.blockers[0].path == "/data" and first.recommendations[
        0
    ].command.endswith(first.mount.source)
    data.chmod(0o755)
    file = data / "item"
    file.touch()
    os.chown(file, 33, 1000)
    file.chmod(0o077)
    control("F02", file, "read", "OWNER_PERMISSION_DENIED", groups=(1000,))
    os.chown(file, 1000, 1000)
    write_acl(file, 7, 5)
    control("F03", file, "write", "ACL_MASK_RESTRICTED")
    control("F03-control", file, "read")
    os.removexattr(file, "system.posix_acl_access")
    file.chmod(0o644)
    paths = {
        "relative": "uploads/../item",
        "absolute": "/data/item",
        "cross": "/database/item",
        "loop": "loop",
        "broken": "absent",
    }
    for key, value in paths.items():
        (data / key).symlink_to(value)
    for key in ("relative", "absolute", "cross"):
        verdict = control("F05-" + key, data / key, "read")
        assert verdict.mount.destination == ("/database" if key == "cross" else "/data")
    control("F05-loop", data / "loop", "read", "SYMLINK_LOOP", lookup_error=errno.ELOOP)
    control(
        "F05-broken",
        data / "broken",
        "read",
        "BROKEN_SYMLINK",
        lookup_error=errno.ENOENT,
    )
    file.chmod(0o666)
    verdict = control("F06", data / "ro/item", "write", "READ_ONLY_MOUNT")
    assert (
        verdict.mount.destination == "/data/ro"
        and not verdict.mount.rw
        and not any(r.command for r in verdict.recommendations)
    )
    file.chmod(0o040)
    control("F07-yes", file, "read", groups=(1000,))
    control("F07-no", file, "read", "OTHER_PERMISSION_DENIED")
    data.chmod(0o1777)
    control("F08", file, "delete", "STICKY_DIRECTORY_RESTRICTION")
    control("F08-owner", file, "delete", uid=1000)
    data.chmod(0o755)
    name = data / "quote '$(id)"
    name.touch()
    name.chmod(0o600)
    denied = control("F12-before", name, "write", "OTHER_PERMISSION_DENIED")
    parts = shlex.split(denied.recommendations[0].command)
    assert parts == [
        "sudo",
        "setfacl",
        "-n",
        "-m",
        "u:33:-w-,m::-w-",
        "--",
        denied.mount.source + "/" + name.name,
    ]
    write_acl(name, 2, 2)
    control("F12-after", name, "write")
    write_acl(name, 7, 5, True)
    restricted = control("F15", name, "write", "ACL_MASK_RESTRICTED")
    assert not any(f.command for f in restricted.recommendations)
    control("F16", uploads / "created", "create")
    binary = uploads / "executable"
    binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    binary.chmod(0o644)
    control("F16-noexec", binary, "exec", "OTHER_PERMISSION_DENIED")
    binary.chmod(0o755)
    control("F16-exec", binary, "exec")
    print(
        f"resolve n={len(durations)} median {statistics.median(durations):.3f} ms p95 {sorted(durations)[math.ceil(len(durations) * 0.95) - 1]:.3f} ms"
    )
    print(
        "Live namespace probes passed. Host environment, process discovery and CLI were excluded."
    )


if __name__ == "__main__":
    compare(globals()["observed_mounts"])
