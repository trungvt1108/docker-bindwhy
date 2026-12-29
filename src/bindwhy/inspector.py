"""Projected Docker CLI metadata and process snapshot validation."""

import http.client
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

from .identity import read_process, select
from .models import (
    AccessRequest,
    Diagnosis,
    Evidence,
    InspectionError,
    MountInfo,
    ProcessIdentity,
)
from .mounts import closest, mount_table

CONTAINER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}")
USER = re.compile(r"([0-9]{1,10})(?::([0-9]{1,10}))?")
FIELDS = "[{{json .Id}},{{json .Name}},{{json .State.Status}},{{json .State.Pid}},{{json .Config.User}},{{json .Mounts}},{{json .HostConfig.UsernsMode}},{{json .AppArmorProfile}}]"


def docker(*args: str) -> str:
    binary = next(
        (
            p
            for p in ("/usr/bin/docker", "/usr/local/bin/docker", "/snap/bin/docker")
            if os.path.isfile(p)
        ),
        None,
    )
    if not binary:
        raise InspectionError(
            "DOCKER_UNAVAILABLE",
            "Install the Docker CLI in a trusted system directory.",
        )
    result = subprocess.run(
        [binary, *args]
        if args[0] == "context"
        else [binary, "--host", "unix:///var/run/docker.sock", *args],
        capture_output=True,
        timeout=7,
        check=False,
    )
    if len(result.stdout) > 4194304 or len(result.stderr) > 65536:
        raise InspectionError(
            "INVALID_ENGINE_RESPONSE", "Oversized projected Docker response."
        )
    err = result.stderr.lower()
    # Docker info can exit zero after rendering a template with null fields.
    if b"permission denied" in err or b"operation not permitted" in err:
        raise PermissionError("Docker socket or CLI access denied")
    if result.returncode:
        if b"client version" in err or b"api version" in err:
            raise InspectionError(
                "API_VERSION_MISMATCH", "Check the daemon and client API versions."
            )
        if b"no such" in err:
            raise InspectionError(
                "CONTAINER_NOT_FOUND", "Check the container name or ID."
            )
        raise InspectionError(
            "DOCKER_UNAVAILABLE",
            "Cannot query Docker. Check daemon status and context.",
        )
    return result.stdout.decode("utf8").strip()


def environment() -> None:
    if sys.platform != "linux":
        raise InspectionError(
            "UNSUPPORTED_PLATFORM", "Run on native Linux with local Docker Engine."
        )
    if os.environ.get("DOCKER_CONTEXT") or not os.environ.get("DOCKER_HOST"):
        endpoint = json.loads(
            docker("context", "inspect", "--format", "{{json .Endpoints.docker.Host}}")
        )
    else:
        endpoint = os.environ["DOCKER_HOST"]
    if not isinstance(endpoint, str):
        raise InspectionError(
            "INVALID_CONTEXT",
            "Select a configured Docker context with a system Unix socket.",
        )
    if endpoint not in ("unix:///var/run/docker.sock", "unix:///run/docker.sock"):
        code = (
            "UNSUPPORTED_USER_NAMESPACE"
            if endpoint.startswith("unix:///run/user/")
            else "REMOTE_DAEMON"
        )
        raise InspectionError(code, "Only the local system Docker socket is supported.")
    if not Path("/proc/self/status").is_file():
        raise InspectionError("PROC_UNAVAILABLE", "Host procfs is required.")
    kernel = Path("/proc/sys/kernel/osrelease").read_text().lower()
    if "microsoft" in kernel or "linuxkit" in kernel or Path("/.dockerenv").exists():
        raise InspectionError(
            "UNSUPPORTED_PLATFORM", "Use the native Linux Docker host."
        )
    security, system = json.loads(
        docker(
            "info", "--format", "[{{json .SecurityOptions}},{{json .OperatingSystem}}]"
        )
    )
    if "desktop" in system.lower():
        raise InspectionError("UNSUPPORTED_PLATFORM", "Docker Desktop daemon.")
    if any("rootless" in option or "userns" in option for option in security):
        raise InspectionError(
            "UNSUPPORTED_USER_NAMESPACE", "Rootless or remapped daemon."
        )
    enforce = Path("/sys/fs/selinux/enforce")
    if (enforce.exists() and enforce.read_text().strip() == "1") or (
        "name=selinux" in security and not enforce.exists()
    ):
        raise InspectionError("SELINUX_UNVERIFIED", "SELinux policy may affect access.")


def configuration(d: Diagnosis) -> tuple[int, list[MountInfo], str]:
    cid, name, state, pid, user, mounts, userns, profile = json.loads(
        docker("container", "inspect", "--format", FIELDS, "--", d.request.container)
    )
    if not re.fullmatch("[a-f0-9]{64}", cid):
        raise ValueError("Invalid ID")
    if (
        type(pid) is not int
        or not isinstance(mounts, list)
        or not all(isinstance(x, str) for x in (name, state, user, profile, userns))
    ):
        raise ValueError("Invalid container projection")
    for m in mounts:
        if (
            type(m["RW"]) is not bool
            or not isinstance(m["Type"], str)
            or not m["Destination"].startswith("/")
            or (m["Type"] == "bind" and not m["Source"].startswith("/"))
        ):
            raise ValueError("Invalid mount fields")
    d.container_id = cid
    d.state = state
    d.evidence.append(
        Evidence(name, state, f"Init host PID {pid}, Config.User {user or '(unset)'}")
    )
    items = [
        MountInfo(
            m["Destination"],
            m["Source"] if m["Type"] == "bind" else "",
            m["Type"],
            m["RW"],
        )
        for m in mounts
    ]
    d.mount = (
        closest(d.request.path, items)
        if not {"..", "."}.intersection(d.request.path.split("/"))
        else None
    )
    if state == "running" and pid <= 0:
        raise InspectionError(
            "PROCESS_CHANGED", "Running container has no live initial PID."
        )
    if state != "running":
        if USER.fullmatch(user):
            d.assumed = user
            d.evidence.append(
                Evidence(d.request.path, "UNKNOWN", f"Assumed user {user}", "assumed")
            )
        d.unknown(
            "ASSUMED_PROCESS_IDENTITY",
            f"Container is {state}. Config.User cannot establish live groups, capabilities or mount flags.",
        )
        return 0, items, profile
    if len({m.destination for m in items}) != len(items):
        raise ValueError("Duplicate mount destination")
    if userns not in ("", "host"):
        raise InspectionError("UNSUPPORTED_USER_NAMESPACE", "Custom user namespace.")
    # Engine responses can enumerate the same mounts in different orders.
    return int(pid), sorted(items, key=lambda item: item.destination), profile


def negotiate(minimum: str, maximum: str) -> str:
    def number(value: str) -> int:
        if not isinstance(value, str) or not re.fullmatch(r"1\.[1-9][0-9]{1,2}", value):
            raise InspectionError(
                "INVALID_ENGINE_RESPONSE", "Malformed Engine version range."
            )
        return int(value[2:])

    level = min(number(maximum), 54)
    if level < max(44, number(minimum)):
        raise InspectionError(
            "API_VERSION_MISMATCH",
            "No compatible Engine API in the range 1.44 through 1.54.",
        )
    return f"1.{level}"


def engine_get(path: str) -> dict[str, object]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect("/var/run/docker.sock")
        conn = http.client.HTTPConnection("localhost")
        conn.sock = sock
        try:
            conn.request("GET", path)
            with conn.getresponse() as response:
                if response.status != 200:
                    code = {
                        400: "API_VERSION_MISMATCH",
                        403: "INSPECTOR_ACCESS_DENIED",
                        404: "CONTAINER_NOT_FOUND",
                    }.get(response.status, "PROCESS_UNAVAILABLE")
                    raise InspectionError(
                        code,
                        f"Local Engine returned HTTP {response.status}. Check Engine compatibility and container state.",
                    )
                data = response.read(1048577)
                if len(data) > 1048576:
                    raise ValueError
                obj = json.loads(data)
                if not isinstance(obj, dict):
                    raise TypeError("Expected an Engine object")
                return obj
        except (http.client.HTTPException, ValueError, TypeError) as exc:
            raise InspectionError(
                "INVALID_ENGINE_RESPONSE", "Invalid or oversized Engine response."
            ) from exc
        finally:
            conn.close()


def pid_rows(cid: str) -> list[list[str]]:
    if not re.fullmatch("[a-f0-9]{64}", cid):
        raise ValueError("Invalid ID")
    engine = engine_get("/version")
    api = negotiate(str(engine.get("MinAPIVersion")), str(engine.get("ApiVersion")))
    rows = engine_get(f"/v{api}/containers/{cid}/top?ps_args=-o%20pid").get("Processes")
    if not isinstance(rows, list) or not all(
        isinstance(row, list) and len(row) == 1 and str(row[0]).strip().isdecimal()
        for row in rows
    ):
        raise InspectionError("INVALID_ENGINE_RESPONSE", "Invalid host PID projection.")
    return rows


def processes(cid: str, init: int, request: AccessRequest) -> ProcessIdentity:
    rows = pid_rows(cid)
    if len(rows) > 4096 or not all(len(row) == 1 for row in rows):
        raise ValueError("Unexpected PID list")
    ids = {int(row[0]) for row in rows}
    if len(rows) != len(ids):
        raise ValueError("Duplicate PID")
    if init not in ids or min(ids) <= 0:
        raise InspectionError("PROCESS_CHANGED", "Init PID absent from docker top.")
    if request.pid and request.pid not in ids:
        raise InspectionError(
            "PROCESS_NOT_FOUND", "Host PID is outside the selected container."
        )
    return select(
        request,
        [
            read_process(pid, cid, init)
            for pid in sorted(ids)
            if not request.pid or pid == request.pid
        ],
    )


def policy(d: Diagnosis, pid: int, profile: str) -> None:
    enabled = Path("/sys/module/apparmor/parameters/enabled")
    if profile or (enabled.exists() and enabled.read_text().startswith("Y")):
        label = Path(f"/proc/{pid}/attr/current").read_text().strip()
        if label == "unconfined":
            if profile and profile != "unconfined":
                d.limitations.append(
                    "Worker is unconfined under AppArmor despite a configured container profile."
                )
            return
        if label == "docker-default (enforce)" and profile == "docker-default":
            d.limitations.append(
                "Standard docker-default profile observed. Only ordinary data paths are modeled. Local profile changes are unverified."
            )
            return
        d.unknown(
            "APPARMOR_UNVERIFIED", "The active AppArmor profile requires policy review."
        )


def inspect(d: Diagnosis) -> None:
    environment()
    init, mounts, profile = configuration(d)
    if not init:
        return
    d.evidence.append(
        Evidence(
            d.request.path, "PROCESS_METADATA", "Checking live identity and procfs."
        )
    )
    initial = read_process(init, d.container_id, init)
    who = processes(d.container_id, init, d.request)
    d.identity = who
    policy(d, who.pid, profile)
    if d.findings:
        return
    import select as polling

    from .resolver import resolve

    with open(f"/proc/{who.pid}/mountinfo", "rb") as info:
        raw = info.read(8_388_609).decode(errors="surrogateescape")
        if len(raw.encode(errors="surrogateescape")) > 8388608:
            raise ValueError("Mount table too large")
    fd = os.pidfd_open(who.pid)
    try:
        watcher = polling.poll()
        watcher.register(fd, polling.POLLIN)
        if read_process(who.pid, d.container_id, init) != who or watcher.poll(0):
            raise InspectionError("PROCESS_CHANGED", "Worker changed before pinning.")
        d.evidence.append(
            Evidence(
                d.request.path,
                "FILESYSTEM_METADATA",
                "Checking the pinned namespace path.",
            )
        )
        resolve(d, who.pid, mount_table(raw), mounts)
        fresh = Diagnosis(d.request)
        if (
            configuration(fresh) != (init, mounts, profile)
            or fresh.container_id != d.container_id
            or read_process(init, d.container_id, init).start_ticks
            != initial.start_ticks
            or processes(d.container_id, init, d.request) != who
            or Path(f"/proc/{who.pid}/mountinfo").read_text(errors="surrogateescape")
            != raw
            or watcher.poll(0)
        ):
            raise InspectionError(
                "PROCESS_CHANGED", "Process or mount snapshot changed. Retry."
            )
    finally:
        os.close(fd)
