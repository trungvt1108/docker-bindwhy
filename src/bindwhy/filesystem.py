"""Read only a pinned regular inode or directory on supported Linux filesystems."""

import errno
import os
import struct
import subprocess
import sys

from .acl import ACL, parse, parse_text
from .models import InspectionError


def read_acl(fd: int) -> ACL:
    try:
        data: bytes = os.getxattr(fd, "system.posix_acl_access")
    except OSError as exc:
        if isinstance(exc, PermissionError):
            raise
        if exc.errno == errno.ENODATA:
            return ()
        for binary in ("/usr/bin/getfacl", "/bin/getfacl"):
            if os.path.isfile(binary):
                result = subprocess.run(
                    [binary, "-acEnp", "--", f"/proc/self/fd/{fd}"],
                    pass_fds=(fd,),
                    capture_output=True,
                    check=False,
                    timeout=3,
                    env={"LC_ALL": "C"},
                )
                if result.returncode == 0 and not result.stderr:
                    return parse_text(result.stdout.decode("ascii"))
                break
        if isinstance(exc, PermissionError):
            raise
        raise InspectionError(
            "ACL_UNAVAILABLE", f"Access xattr unavailable ({exc.errno})."
        ) from exc
    return parse(data)


def flags(fd: int) -> tuple[int | None, str]:
    import fcntl

    if sys.byteorder != "little" or os.uname().machine not in (
        "x86_64",
        "aarch64",
        "arm64",
    ):
        return None, "Unsupported ioctl ABI."
    buf = bytearray(8)
    try:
        fcntl.ioctl(fd, 0x80086601, buf, True)
    except PermissionError:
        raise
    except OSError as exc:
        return None, f"FS_IOC_GETFLAGS unavailable ({exc.errno})."
    return struct.unpack_from("<I", buf)[0], ""
