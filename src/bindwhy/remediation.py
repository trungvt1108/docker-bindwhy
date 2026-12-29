"""Propose one host-side change only after checking its local effect."""

import shlex
import stat
from dataclasses import replace

from .acl import GROUP, GROUP_OBJ, MASK, OTHER, OWNER, USER, access, bits, validate
from .engine import permits
from .models import ACLEntry, Diagnosis, FileMetadata, Remediation, Verdict


def suggest(d: Diagnosis, f: FileMetadata, need: int) -> Remediation:
    who = d.identity
    review = Remediation(
        "Inspect the host access ACL and effective mount. Verify the selected PID and run the same check again."
    )
    if (
        d.verdict != Verdict.DENIED
        or (d.mount and not d.mount.rw)
        or not who
        or not f.host
        or not f.mount
        or not f.mount.rw
        or "ro" in f.mount.flags
        or f.mount.kind != "bind"
        or f.acl is None
        or f.flags is None
        or f.flags & 48
        or f.mode & 0o6000
        or (f.links > 1 and not stat.S_ISDIR(f.mode))
        or not f.host.startswith("/")
        or not f.host.isprintable()
        or not f.host.isascii()
        or f.host == "/"
        or any(part in {"", ".", ".."} for part in f.host.split("/")[1:])
        or d.request.operation == "delete"
    ):
        return review
    cls, raw, mask = access(f, who, need)
    original = raw & mask
    if permits(f, who, need)[0]:
        return review
    if cls == "OWNER":
        updated = replace(
            f,
            mode=f.mode | need << 6,
            acl=tuple(
                replace(e, perm=e.perm | need) if e.tag == OWNER else e for e in f.acl
            ),
        )
        command = [
            "sudo",
            "chmod",
            "u+" + bits(need & ~raw).replace("-", ""),
            "--",
            f.host,
        ]
    else:
        if cls == "GROUP" and f.acl:
            return Remediation(
                "Review each matching group entry before replacing group access with a named user ACL."
            )
        entries = list(f.acl) or [
            ACLEntry(OWNER, f.mode >> 6 & 7),
            ACLEntry(GROUP_OBJ, f.mode >> 3 & 7),
            ACLEntry(OTHER, f.mode & 7),
        ]
        mask = next((e.perm for e in entries if e.tag == MASK), f.mode >> 3 & 7)
        new_mask = mask | need | (raw if cls == "OTHER" else 0)
        others = [e for e in entries if not (e.tag == USER and e.id == who.uid)]
        if any(
            e.tag in (GROUP_OBJ, GROUP, USER) and e.perm & new_mask != e.perm & mask
            for e in others
        ):
            return Remediation(
                "Widening the ACL mask would grant another entry extra access. Review masked entries first."
            )
        desired = raw | need

        simulated = [e for e in others if e.tag != MASK] + [
            ACLEntry(USER, desired, who.uid),
            ACLEntry(MASK, new_mask),
        ]
        acl = validate(tuple(sorted(simulated, key=lambda e: (e.tag, e.id))))
        updated = replace(f, mode=(f.mode & ~0o070) | (new_mask << 3), acl=acl)
        command = [
            "sudo",
            "setfacl",
            "-n",
            "-m",
            f"u:{who.uid}:{bits(desired)},m::{bits(new_mask)}",
            "--",
            f.host,
        ]
    if not permits(updated, who, need)[0]:
        return review
    if not permits(updated, who, original)[0]:
        return review
    if cls != "OWNER" and desired & new_mask != original | need:
        return review
    return Remediation(
        "This addresses only the failed check. Verify the host inode and ACL before applying, then rerun BindWhy.",
        shlex.join(command),
    )
