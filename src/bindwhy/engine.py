"""Evaluate one observed snapshot, without filesystem or process I/O."""

import stat

from .acl import access, bits
from .models import Diagnosis, Evidence, FileMetadata, Finding, ProcessIdentity, Verdict

DAC_OVERRIDE = 2
DAC_READ_SEARCH = 4
FOWNER = 8
IMMUTABLE = 16
APPEND = 32


def permits(f: FileMetadata, p: ProcessIdentity, need: int) -> tuple[bool, str, str]:
    cls, raw, mask = access(f, p, need)
    effective = raw & mask
    detail = f"{cls} {bits(raw)} mask {bits(mask)} effective {bits(effective)} needs {bits(need)}"
    if effective & need == need:
        return True, cls, detail
    directory = stat.S_ISDIR(f.mode)
    if p.caps & DAC_OVERRIDE and (directory or not need & 1 or f.mode & 0o111):
        return True, cls, detail + " via CAP_DAC_OVERRIDE"
    if p.caps & DAC_READ_SEARCH and not need & 2 and (directory or need == 4):
        return True, cls, detail + " via CAP_DAC_READ_SEARCH"
    code = "ACL_MASK_RESTRICTED" if raw & need == need else cls + "_PERMISSION_DENIED"
    return False, code, detail


def deny(d: Diagnosis, f: FileMetadata, code: str, detail: str) -> None:
    d.verdict = Verdict.DENIED
    finding = Finding(code, f.path, detail)
    d.blockers.append(finding)
    d.findings.append(finding)
    d.evidence.append(Evidence(f.path, "DENIED", detail))


def check(d: Diagnosis, f: FileMetadata, need: int, traverse: bool = False) -> bool:
    assert d.identity
    if f.acl is None:
        d.unknown("ACL_UNAVAILABLE", "Cannot verify access ACL.", f.path)
        return False
    ok, code, detail = permits(f, d.identity, need)
    info = f"{f.uid}:{f.gid} {stat.S_IMODE(f.mode):04o} {detail}"
    if not ok:
        if traverse:
            d.findings.append(Finding(code, f.path, info))
            code = "PARENT_TRAVERSAL_DENIED"
            info = f"UID {d.identity.uid} cannot traverse {f.path}. " + info
        deny(d, f, code, info)
        return False
    d.evidence.append(Evidence(f.path, "PASS", info))
    return True


def evaluate(
    d: Diagnosis, parents: list[FileMetadata], target: FileMetadata | None
) -> tuple[FileMetadata, int] | None:
    """Return the failed DAC check for a possible local repair."""
    who = d.identity
    if not who:
        d.unknown("INSUFFICIENT_EVIDENCE", "Process credentials unavailable.")
        return None
    op = d.request.operation
    if op == "write" and target and stat.S_ISDIR(target.mode):
        op = "create file"
    d.operation = op
    for parent in parents:
        if not stat.S_ISDIR(parent.mode):
            d.unknown(
                "NOT_DIRECTORY", "A path component is not a directory.", parent.path
            )
            return None
        if not check(d, parent, 1, True):
            d.evidence.append(
                Evidence(
                    d.request.path,
                    "UNREACHABLE",
                    "Remaining checks not evaluated.",
                    "unavailable",
                )
            )
            return parent, 1
    if op == "create" and target:
        d.unknown("TARGET_EXISTS", "The target already exists.")
        return None
    if not target and op != "create":
        d.unknown("MISSING_TARGET", "Target does not exist.")
        return None
    if op in ("create", "delete") and not parents:
        d.unknown("MISSING_PARENT", "A parent directory is required.")
        return None
    node = parents[-1] if op in ("create", "delete") else target
    assert node
    if not stat.S_ISREG(node.mode) and not stat.S_ISDIR(node.mode):
        d.unknown(
            "UNSUPPORTED_FILE", "Only directories and regular files are supported."
        )
        return None
    mount = node.mount
    if not mount:
        d.unknown("MOUNT_UNKNOWN", "Effective mount unavailable.")
        return None
    if (
        op == "delete"
        and target
        and (target.mount != mount or stat.S_ISDIR(target.mode))
    ):
        d.unknown("UNSUPPORTED_DELETE", "Select a regular file below the mount point.")
        return None
    if op == "exec":
        if not stat.S_ISREG(node.mode):
            d.unknown("UNSUPPORTED_EXEC", "Select a regular file.")
            return None
        if "noexec" in mount.flags:
            deny(d, node, "EXECUTION_DISABLED", "The mount has noexec.")
            return None
    if op in ("write", "create", "create file", "delete"):
        if not mount.rw or "ro" in mount.flags:
            deny(d, node, "READ_ONLY_MOUNT", "The effective mount is read-only.")
            return None
        for obj in [node, target] if op == "delete" else [node]:
            assert obj
            if obj.flags is None:
                d.unknown(
                    "FLAGS_UNAVAILABLE",
                    obj.flag_error or "Inode flags unavailable.",
                    obj.path,
                )
                return None
            if obj.flags & IMMUTABLE:
                deny(d, obj, "IMMUTABLE_FILE", "The inode is immutable.")
                return None
            if obj.flags & APPEND:
                d.unknown(
                    "APPEND_ONLY",
                    "Append-only operation semantics are outside scope.",
                    obj.path,
                )
                return None
    need = {
        "read": 4,
        "write": 2,
        "exec": 1,
        "create": 3,
        "create file": 3,
        "delete": 3,
    }[op]
    if op == "delete" and target:
        d.evidence.append(
            Evidence(
                target.path,
                "OBSERVED",
                f"File owner {target.uid}:{target.gid}, parent sticky {bool(node.mode & stat.S_ISVTX)}",
            )
        )
    if not check(d, node, need):
        return node, need
    if (
        op == "delete"
        and target
        and node.mode & stat.S_ISVTX
        and who.uid not in (node.uid, target.uid)
        and not who.caps & FOWNER
    ):
        deny(
            d,
            node,
            "STICKY_DIRECTORY_RESTRICTION",
            "Sticky directory requires file or directory ownership or CAP_FOWNER.",
        )
        return None
    d.verdict = Verdict.PASS
    return None
