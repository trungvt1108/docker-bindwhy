"""Local host PIDs. Never read cmdline or environ."""

import os
from dataclasses import replace
from pathlib import Path

from .models import AccessRequest, InspectionError, ProcessIdentity


def credentials(status: str, pid: int) -> ProcessIdentity:
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    uids = tuple(map(int, fields["Uid"].split()))
    gids = tuple(map(int, fields["Gid"].split()))
    if (
        len(uids) != 4
        or len(gids) != 4
        or int(fields["Pid"]) != pid
        or fields["State"].strip()[0] in "ZX"
    ):
        raise InspectionError(
            "PROCESS_CHANGED", "Process credentials are no longer stable."
        )
    return ProcessIdentity(
        uids[3],
        gids[3],
        tuple(sorted(map(int, fields["Groups"].split()))),
        int(fields["CapEff"], 16),
        pid,
        uids,
        gids,
    )


def validate_map(raw: str) -> None:
    if raw.split() != ["0", "0", "4294967295"]:
        raise InspectionError(
            "UNSUPPORTED_USER_NAMESPACE", "Non-initial UID or GID mapping."
        )


def select(request: AccessRequest, people: list[ProcessIdentity]) -> ProcessIdentity:
    if request.pid:
        people = [p for p in people if p.pid == request.pid]
    if request.user:
        uid, _, gid = request.user.partition(":")
        people = [
            p for p in people if p.uid == int(uid) and (not gid or p.gid == int(gid))
        ]
    if not people:
        raise InspectionError(
            "PROCESS_NOT_FOUND",
            "No matching live host PID. Check docker top and retry.",
        )
    if len({(p.uid, p.gid, p.groups, p.caps, p.uids, p.gids) for p in people}) != 1:
        choices = "; ".join(
            f"PID {p.pid} UID {p.uid} GID {p.gid} groups {p.groups} CapEff {p.caps:x}"
            for p in people[:8]
        )
        raise InspectionError(
            "PROCESS_IDENTITY_AMBIGUOUS",
            f"{choices}. Select --pid HOST_PID or --user UID:GID.",
        )
    return min(people, key=lambda p: p.pid)


def read_process(pid: int, cid: str, init: int) -> ProcessIdentity:
    base = Path("/proc") / str(pid)
    before = (base / "stat").read_text().rsplit(")", 1)[1].split()[19]
    if not any(
        cid
        in line.split(":", 2)[-1]
        .replace(".scope", "")
        .replace("docker-", "")
        .split("/")
        for line in (base / "cgroup").read_text().splitlines()
    ):
        raise InspectionError(
            "PID_OWNERSHIP_UNKNOWN", f"Cannot confirm PID {pid} cgroup membership."
        )
    for ns in ("uid_map", "gid_map"):
        validate_map((base / ns).read_text())
    if not os.path.samefile(base / "ns/user", "/proc/self/ns/user"):
        raise InspectionError("UNSUPPORTED_USER_NAMESPACE", "Different user namespace.")
    if not os.path.samefile(
        base / "ns/mnt", f"/proc/{init}/ns/mnt"
    ) or not os.path.samefile(base / "root", f"/proc/{init}/root"):
        raise InspectionError(
            "NAMESPACE_CHANGED", "Process uses a different root or mount namespace."
        )
    p = credentials((base / "status").read_text(), pid)
    after = (base / "stat").read_text().rsplit(")", 1)[1].split()[19]
    if before != after:
        raise InspectionError("PROCESS_CHANGED", "PID was reused.")
    return replace(p, start_ticks=int(before))
