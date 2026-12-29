"""Use a root descriptor stack. No untrusted component is followed by the observer."""

import os
import stat
from collections import deque
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

from .engine import evaluate, permits
from .filesystem import flags, read_acl
from .models import Diagnosis, Evidence, FileMetadata, InspectionError, MountInfo
from .mounts import effective, host_path
from .remediation import suggest


def validate_path(path: str) -> None:
    if (
        not path.startswith("/")
        or len(os.fsencode(path)) >= 4096
        or any(len(os.fsencode(p)) > 255 for p in path.split("/"))
        or not path.isprintable()
    ):
        raise InspectionError(
            "INVALID_PATH",
            "Provide an absolute, printable Linux path under 4096 bytes.",
        )


def walk(
    path: str,
    lookup: Callable[[str], str | None],
    delete: bool = False,
    create: bool = False,
    search: Callable[[str], None] | None = None,
) -> tuple[list[str], str]:
    validate_path(path)
    pending = deque(p for p in path.split("/") if p)
    if path.endswith("/"):
        pending.append(".")
    parts: list[str] = []
    parents: list[str] = []
    # Search applies to dot and dot-dot even at the end of the path.
    links = 0
    while pending:
        here = "/" + "/".join(parts)
        if len(parents) >= 4096:
            raise InspectionError(
                "PATH_LIMIT", "Expanded lookup exceeds the inspection limit."
            )
        parents.append(here)
        part = pending.popleft()
        if search and part in (".", ".."):
            search(here)
        if part == ".":
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        candidate = here.rstrip("/") + "/" + part
        validate_path(candidate)
        try:
            target = lookup(candidate)
        except FileNotFoundError:
            if create and not pending:
                # A missing leaf can follow links in its existing parents.
                return parents, candidate
            raise
        if target is None:
            parts.append(part)
            continue
        if create and not pending:
            raise InspectionError(
                "TARGET_EXISTS", "Destination exists as a symbolic link."
            )
        if delete and not pending:
            raise InspectionError(
                "SYMLINK_DELETE", "Unlink of a symlink is outside scope."
            )
        links += 1
        if links > 40:
            raise InspectionError("SYMLINK_LOOP", "Exceeded the Linux symlink limit.")
        if not target or not target.isprintable():
            raise InspectionError("INVALID_LINK", "Invalid symlink target.")
        if target.startswith("/"):
            parts.clear()
        suffix = [p for p in target.split("/") if p]
        if target.endswith("/"):
            suffix.append(".")
        if sum(len(os.fsencode(p)) + 1 for p in (*suffix, *pending)) > 4096:
            raise InspectionError(
                "PATH_LIMIT", "Expanded link exceeds snapshot limits."
            )
        pending.extendleft(reversed(suffix))
    return parents, "/" + "/".join(parts)


def pinned(stack: ExitStack, name: str, parent: int | None = None) -> int:
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def mount_id(fd: int) -> int:
    return int(
        next(
            line.split()[1]
            for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
            if line.startswith("mnt_id:")
        )
    )


def snapshot(fd: int) -> tuple[int, ...]:
    s = os.fstat(fd)
    return s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_ctime_ns, s.st_nlink


def verify_host(host: str, fd: int, link: bool = False) -> None:
    validate_path(host)
    with ExitStack() as stack:
        cursor = pinned(stack, "/")
        for item in host.split("/"):
            if not item:
                continue
            if item in (".", ".."):
                raise InspectionError("UNVERIFIED_MOUNT", "Noncanonical bind source.")
            cursor = pinned(stack, item, cursor)
            if stat.S_ISLNK(os.fstat(cursor).st_mode) and not (
                link and item == host.rsplit("/", 1)[-1]
            ):
                raise InspectionError("UNVERIFIED_MOUNT", "Symlink in host source.")
        if snapshot(cursor) != snapshot(fd):
            raise InspectionError(
                "UNVERIFIED_MOUNT", "Bind source inode differs from the namespace view."
            )


def resolve(
    d: Diagnosis, pid: int, table: dict[int, MountInfo], mounts: list[MountInfo]
) -> None:
    with ExitStack() as stack:
        root = os.open(f"/proc/{pid}/root", os.O_PATH | os.O_DIRECTORY)
        stack.callback(os.close, root)
        nodes = {"/": root}
        versions = {"/": snapshot(root)}
        cache: dict[str, FileMetadata] = {}
        links: set[str] = set()

        def metadata(path: str) -> FileMetadata:
            if path in cache:
                return cache[path]
            fd = nodes[path]
            m = effective(path, mount_id(fd), table, mounts)
            info = os.fstat(fd)
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise InspectionError("UNSUPPORTED_FILE", f"Special file at {path}.")
            host = None
            if m.kind == "bind":
                host = host_path(path, m)
                verify_host(host, fd)
            d.evidence.append(
                Evidence(path, "INODE_METADATA", "Reading pinned inode metadata.")
            )
            # Reopen only the pinned, type-checked inode for metadata syscalls.
            with ExitStack() as temporary:
                reader = os.open(
                    f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
                )
                temporary.callback(os.close, reader)
                if snapshot(reader) != versions[path]:
                    raise InspectionError(
                        "METADATA_CHANGED", f"Inode changed at {path}."
                    )
                entries = read_acl(reader)
                value, reason = flags(reader)
            cache[path] = FileMetadata(
                path,
                info.st_uid,
                info.st_gid,
                info.st_mode,
                entries,
                value,
                m,
                host,
                reason,
                info.st_nlink,
            )
            return cache[path]

        # Bound descriptor and CPU costs of amplified link targets.
        if len(mounts) > 8192:
            raise InspectionError("SNAPSHOT_LIMIT", "Too many Docker mounts.")
        observed_parents: list[FileMetadata] = []
        if not d.identity:
            raise InspectionError(
                "INSUFFICIENT_EVIDENCE", "Live filesystem credentials are required."
            )
        subject = d.identity

        def search(parent: str) -> None:
            if not stat.S_ISDIR(versions[parent][2]):
                raise InspectionError("NOT_DIRECTORY", f"{parent} is not a directory.")
            # Stop before looking below an inaccessible parent, even as root.
            parent_info = metadata(parent)
            observed_parents.append(parent_info)
            if not permits(parent_info, subject, 1)[0]:
                raise InspectionError("PARENT_TRAVERSAL_DENIED", parent)

        def lookup(candidate: str) -> str | None:
            parent, name = candidate.rsplit("/", 1)
            parent = parent or "/"
            search(parent)
            if candidate not in nodes:
                try:
                    fd = pinned(stack, name, nodes[parent])
                except FileNotFoundError:
                    d.evidence.append(
                        Evidence(candidate, "ABSENT", "Namespace entry missing.")
                    )
                    raise
                nodes[candidate] = fd
                versions[candidate] = snapshot(fd)
            fd = nodes[candidate]
            m = effective(candidate, mount_id(fd), table, mounts)
            if stat.S_ISLNK(versions[candidate][2]):
                if "nosymfollow" in m.flags or versions[parent][2] & 0o1002 == 0o1002:
                    raise InspectionError(
                        "RESTRICTED_SYMLINK",
                        f"Symlink protection may apply at {candidate}.",
                    )
                if m.kind == "bind":
                    verify_host(host_path(candidate, m), fd, True)
                target = os.readlink("", dir_fd=fd)
                links.add(candidate)
                d.evidence.append(Evidence(candidate, "SYMLINK", target))
                return target
            return None

        def stable() -> None:
            for location, descriptor in nodes.items():
                if snapshot(descriptor) != versions[location]:
                    raise InspectionError(
                        "METADATA_CHANGED", f"Snapshot changed at {location}."
                    )
                known = cache.get(location)
                if known and known.host:
                    verify_host(known.host, descriptor)
            # Re-open the original names relative to the held directory handles.
            # An fd can still name the old inode after an atomic rename.
            with ExitStack() as check:
                for name, original_fd in nodes.items():
                    if name == "/":
                        continue
                    base, leaf = name.rsplit("/", 1)
                    again = pinned(check, leaf, nodes[base or "/"])
                    if snapshot(again) != versions[name] or mount_id(again) != mount_id(
                        original_fd
                    ):
                        raise InspectionError(
                            "METADATA_CHANGED", f"Directory entry changed at {name}."
                        )
            if not os.path.samefile(root, f"/proc/{pid}/root"):
                raise InspectionError("NAMESPACE_CHANGED", "Process root changed.")

        try:
            parents, target = walk(
                d.request.path,
                lookup,
                delete=d.request.operation == "delete",
                create=d.request.operation == "create",
                search=search,
            )
        except InspectionError as exc:
            if exc.code != "PARENT_TRAVERSAL_DENIED":
                raise
            blocked = str(exc)
            d.mount = metadata(blocked).mount
            if not d.mount or d.mount.kind != "bind":
                raise
            failed_parent = evaluate(d, observed_parents, None)
            stable()
            if failed_parent:
                d.recommendations.append(suggest(d, *failed_parent))
            return
        except FileNotFoundError:
            raise InspectionError(
                "BROKEN_SYMLINK" if links else "MISSING_TARGET",
                "A path component is missing. Check the target and parent.",
            ) from None
        current = metadata(target) if target in nodes else None
        chain = [metadata(p) for p in parents]
        d.mount = (current or chain[-1]).mount
        if not d.mount or d.mount.kind != "bind":
            raise InspectionError(
                "NOT_BIND_MOUNT", "Select a path on a Docker bind mount."
            )
        failed = evaluate(d, chain, current)
        stable()
        if failed:
            d.recommendations.append(suggest(d, *failed))
