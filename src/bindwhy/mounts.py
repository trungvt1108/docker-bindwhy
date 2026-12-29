import re
from dataclasses import replace

from .models import InspectionError, MountInfo


def closest(path: str, mounts: list[MountInfo]) -> MountInfo | None:
    return max(
        (
            m
            for m in mounts
            if path == m.destination or path.startswith(m.destination.rstrip("/") + "/")
        ),
        key=lambda m: len(m.destination),
        default=None,
    )


def unescape(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def mount_table(data: str) -> dict[int, MountInfo]:
    result = {}
    for line in data.splitlines():
        pre, post = line.split(" - ", 1)
        fields = pre.split()
        fs, _, options = post.split()[:3]
        flags = tuple(sorted(set(fields[5].split(",") + options.split(","))))
        num = int(fields[0])
        if (
            num <= 0
            or num in result
            or not fields[4].startswith("/")
            or len({"ro", "rw"}.intersection(fields[5].split(","))) != 1
            or len({"ro", "rw"}.intersection(options.split(","))) != 1
        ):
            raise ValueError("Malformed or duplicate mount record")
        result[num] = MountInfo(
            unescape(fields[4]),
            "",
            "namespace",
            "ro" not in flags,
            tuple(
                x
                for x in flags
                if x in ("ro", "noexec", "nosymfollow", "nosuid", "nodev")
            ),
            fs,
            num,
        )
    return result


def effective(
    path: str, num: int, table: dict[int, MountInfo], configured: list[MountInfo]
) -> MountInfo:
    actual = table[num]
    if actual.filesystem not in {
        "ext4",
        "xfs",
        "btrfs",
        "tmpfs",
        "overlay",
        "ext2",
        "ext3",
    }:
        raise InspectionError(
            "UNSUPPORTED_FILESYSTEM",
            f"{path}: unsupported filesystem {actual.filesystem}.",
        )
    mount = closest(path, configured)
    if not mount:
        if actual.destination != "/":
            raise InspectionError(
                "UNVERIFIED_MOUNT", f"Unmapped submount at {actual.destination}."
            )
        return actual
    if mount.kind != "bind":
        raise InspectionError(
            "UNSUPPORTED_MOUNT", f"{mount.destination} is a {mount.kind} mount."
        )
    if actual.destination != mount.destination:
        raise InspectionError(
            "UNVERIFIED_MOUNT",
            f"Effective mount {actual.destination} differs from {mount.destination} ({actual.flags}).",
        )
    if actual.rw != mount.rw:
        raise InspectionError(
            "MOUNT_CHANGED", "Docker and kernel mount access disagree."
        )
    return replace(actual, source=mount.source, kind=mount.kind)


def host_path(path: str, mount: MountInfo) -> str:
    return mount.source.rstrip("/") + path[len(mount.destination.rstrip("/")) :] or "/"
