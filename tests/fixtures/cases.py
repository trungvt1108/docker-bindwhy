"""Independent filesystem and syscall expectations. No BindWhy imports."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    label: str
    operation: str = "read"
    item: str = "item"
    code: str = ""
    uid: int = 33
    gid: int = 33
    mode: int = 0o644
    owner: int = 1000
    group: int = 1000
    parent: int = 0o755
    options: tuple[str, ...] = ()
    error: str = "EACCES"


CASES = [
    Case(
        "F01-parent", "create", "uploads/new", "PARENT_TRAVERSAL_DENIED", parent=0o700
    ),
    Case("F02-owner", code="OWNER_PERMISSION_DENIED", mode=0o077, owner=33, gid=1000),
    Case("F03-mask", "write", code="ACL_MASK_RESTRICTED"),
    Case("F04-drop", code="OTHER_PERMISSION_DENIED", uid=0, gid=0, mode=0),
    Case("F04-control", uid=0, gid=0, mode=0, options=("--cap-add", "DAC_OVERRIDE")),
    *[
        Case("F05-" + name.replace("/", "_"), item=name)
        for name in ("uploads/item", "relative", "absolute", "cross", "sub/../relative")
    ],
    Case("F05-loop", item="loop", code="SYMLINK_LOOP", error="ELOOP"),
    Case("F05-broken", item="broken", code="BROKEN_SYMLINK", error="ENOENT"),
    Case("F06-read"),
    Case("F06-write", "write", code="READ_ONLY_MOUNT", mode=0o666, error="EROFS"),
    Case("F06-create", "create", "new", "READ_ONLY_MOUNT", parent=0o777, error="EROFS"),
    Case("F06-delete", "delete", code="READ_ONLY_MOUNT", parent=0o777, error="EROFS"),
    Case("F07-yes", mode=0o040, options=("--group-add", "1000")),
    Case("F07-no", mode=0o040, code="OTHER_PERMISSION_DENIED"),
    Case("F08-file", "delete", owner=33, parent=0o1777),
    Case("F08-dir", "delete", uid=1000, parent=0o1777),
    Case(
        "F08-other",
        "delete",
        code="STICKY_DIRECTORY_RESTRICTION",
        parent=0o1777,
        error="EPERM",
    ),
    Case(
        "F08-cap",
        "delete",
        uid=0,
        gid=0,
        parent=0o1777,
        options=("--cap-add", "FOWNER"),
    ),
    Case("F09-exit", code="ASSUMED_PROCESS_IDENTITY"),
    Case(
        "F09-loop",
        code="ASSUMED_PROCESS_IDENTITY",
        options=("--restart", "on-failure:10"),
    ),
    Case("F10-process", code="INSPECTOR_ACCESS_DENIED"),
    Case("F10-filesystem", code="INSPECTOR_ACCESS_DENIED", mode=0),
    Case("F10-subject", code="OTHER_PERMISSION_DENIED", mode=0),
    Case("F10-partial", code="INSPECTOR_ACCESS_DENIED"),
    Case(
        "F11-worker",
        code="OTHER_PERMISSION_DENIED",
        mode=0o600,
        uid=0,
        gid=0,
        options=("--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "KILL"),
    ),
    Case("F12-fix", "write", code="OTHER_PERMISSION_DENIED", mode=0o600),
    Case("F13-remote", code="REMOTE_DAEMON"),
    Case("F14-set", "write", code="IMMUTABLE_FILE", mode=0o666, error="EPERM"),
    Case("F14-clear", "write", mode=0o666),
    Case("F15-safe", "write", "file '$(id);", "OTHER_PERMISSION_DENIED", mode=0o600),
    Case("F15-risk", "write", code="ACL_MASK_RESTRICTED"),
    Case("F16-missing", "create", "new", parent=0o777),
    Case("F16-exec", "exec", mode=0o755),
    Case("F16-noexec", "exec", mode=0o644, code="OTHER_PERMISSION_DENIED"),
    Case("F16-mount", "exec", mode=0o755, code="EXECUTION_DISABLED"),
    Case("F16-dir", "write", "uploads"),
]


def phases(c):
    if c.label == "F11-worker":
        return ("ambiguous", "user", "pid", "exited")
    if c.label in ("F12-fix", "F15-safe"):
        return ("before", "after")
    return ("initial",)


def expectation(c, phase):
    if phase == "after":
        return "OK", "PASS", "", ""
    if phase == "ambiguous":
        return "AMBIGUOUS", "INCONCLUSIVE", "PROCESS_IDENTITY_AMBIGUOUS", ""
    if phase == "exited":
        return "WORKER_EXITED", "INCONCLUSIVE", "PROCESS_NOT_FOUND", ""
    if c.label.startswith(("F09", "F10", "F13")) and c.label != "F10-subject":
        return c.label, "INCONCLUSIVE", c.code, ""
    if c.label in {"F05-loop", "F05-broken"}:
        return c.error, "INCONCLUSIVE", c.code, ""
    if not c.code:
        return "OK", "PASS", "", ""
    path = (
        "/data"
        if c.label.startswith(("F01", "F08", "F06-create", "F06-delete"))
        else "/data/" + c.item
    )
    return c.error, "DENIED", c.code, path
