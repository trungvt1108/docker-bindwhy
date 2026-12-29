"""BindWhy command-line contract."""

import argparse
import subprocess
import sys
from typing import NoReturn

from . import __version__
from .inspector import CONTAINER, USER, inspect
from .models import AccessRequest, Diagnosis, InspectionError, Remediation, Verdict
from .output import emit
from .resolver import validate_path


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise InspectionError("INVALID_ARGUMENT", message)


def parser() -> Parser:
    cli = Parser(
        prog="bindwhy",
        allow_abbrev=False,
        description="Explain Linux Docker bind mount permissions. Default: --read.",
    )
    cli.add_argument("--version", action="version", version=f"BindWhy {__version__}")
    cli.add_argument("container")
    cli.add_argument("path", help="absolute container path")
    ops = cli.add_mutually_exclusive_group()
    for op, help_text in {
        "read": "read file or list directory",
        "write": "write contents or create a child in a directory",
        "create": "create a new regular file at an absent path",
        "delete": "unlink a regular file",
        "exec": "check execution permissions only",
    }.items():
        ops.add_argument(
            "--" + op, action="store_const", const=op, dest="operation", help=help_text
        )
    cli.set_defaults(operation="read")
    identity = cli.add_mutually_exclusive_group()
    identity.add_argument("--pid", type=int, help="select host PID")
    identity.add_argument(
        "--user", metavar="UID[:GID]", help="filter observed filesystem IDs"
    )
    form = cli.add_mutually_exclusive_group()
    form.add_argument("--plain", action="store_true", help="disable color")
    form.add_argument("--json", action="store_true", help="emit a single JSON document")
    return cli


def validate(q: AccessRequest) -> None:
    if not CONTAINER.fullmatch(q.container):
        raise InspectionError("INVALID_CONTAINER", "Use a Docker container name or ID.")
    validate_path(q.path)
    if q.pid is not None and not 0 < q.pid <= 2147483647:
        raise InspectionError("INVALID_PID", "Use a positive host PID.")
    if q.user is not None and (
        not USER.fullmatch(q.user)
        or any(int(v) >= 4294967295 for v in q.user.split(":"))
    ):
        raise InspectionError("INVALID_USER", "Use numeric UID or UID:GID.")
    if q.operation in ("delete", "create") and (
        q.path.endswith(("/", "/.", "/.."))
        or "//" in q.path
        or "/../" in q.path
        or "/./" in q.path
    ):
        raise InspectionError(
            "INVALID_PATH", "Use a canonical destination for create or delete."
        )


def diagnose(q: AccessRequest) -> Diagnosis:
    d = Diagnosis(q, operation=q.operation)
    try:
        validate(q)
        inspect(d)
    except InspectionError as exc:
        d.unknown(exc.code, str(exc))
    except PermissionError:
        stage = "Docker socket"
        if any(e.status == "INODE_METADATA" for e in d.evidence):
            stage = "filesystem metadata"
        elif d.identity:
            stage = "live process metadata"
        elif d.container_id:
            stage = "process metadata"
        d.unknown(
            "INSPECTOR_ACCESS_DENIED",
            f"Inspector lacks access to {stage}. Check observer permissions.",
        )
        d.recommendations = [
            Remediation(
                "Verify the absolute path from command -v bindwhy and the Docker context before rerunning that trusted binary with elevated access."
            )
        ]
    except subprocess.TimeoutExpired:
        d.unknown("TIMEOUT", "Metadata query timed out. Check Docker and retry.")
    except (
        OSError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        AttributeError,
        StopIteration,
        OverflowError,
        RuntimeError,
    ) as exc:
        d.unknown(
            "INSUFFICIENT_EVIDENCE",
            f"Could not verify the snapshot ({type(exc).__name__}). Check procfs, mount metadata and container state.",
        )
    if d.verdict == Verdict.INCONCLUSIVE:
        d.recommendations = [r for r in d.recommendations if not r.command]
        if not d.recommendations:
            d.recommendations.append(
                Remediation(
                    "Select a live process using --pid HOST_PID."
                    if d.findings and d.findings[-1].code.startswith("PROCESS_")
                    else "Resolve the reported limitation before retrying."
                )
            )
    if d.blockers and not d.recommendations:
        d.recommendations.append(
            Remediation(
                {
                    "READ_ONLY_MOUNT": "Review the effective mount and choose an intended writable location.",
                    "EXECUTION_DISABLED": "Verify the executable location and mount policy.",
                    "IMMUTABLE_FILE": "Confirm the inode protection policy with the filesystem owner.",
                    "STICKY_DIRECTORY_RESTRICTION": "Verify file and directory ownership with the operator.",
                }.get(
                    d.blockers[0].code,
                    "Review the first failed check with the host administrator.",
                )
            )
        )
    return d


def run() -> int:
    args = sys.argv[1:]
    try:
        ns = parser().parse_args(args)
    except InspectionError as exc:
        d = Diagnosis(AccessRequest("", ""))
        d.unknown(exc.code, str(exc))
        return emit(d, "--json" in args, True)
    request = AccessRequest(ns.container, ns.path, ns.operation, ns.pid, ns.user)
    return emit(diagnose(request), ns.json, ns.plain)


def main() -> int:
    try:
        return run()
    except BrokenPipeError:
        sys.stdout.close()
        return 2
    except (KeyboardInterrupt, OSError, ValueError, RuntimeError, UnicodeError) as exc:
        d = Diagnosis(AccessRequest("", ""))
        if isinstance(exc, KeyboardInterrupt):
            d.unknown("INTERRUPTED", "Inspection interrupted.")
        else:
            d.unknown(
                "INTERNAL_ERROR", "Inspection failed. Retry with a stable target."
            )
        return emit(d, "--json" in sys.argv[1:], True)
