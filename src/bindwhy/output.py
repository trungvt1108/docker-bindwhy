import json
import os
import shutil
import sys
import textwrap
from dataclasses import asdict
from typing import Any

from . import __version__
from .models import Diagnosis, Verdict

EXIT = {Verdict.PASS: 0, Verdict.DENIED: 1, Verdict.INCONCLUSIVE: 2}


def document(d: Diagnosis) -> dict[str, Any]:
    payload = asdict(d)
    if d.identity:
        payload["identity"].pop("start_ticks")
    return {
        "schema_version": "1.0",
        "version": __version__,
        "exit_code": EXIT[d.verdict],
        **payload,
    }


def safe(value: str) -> str:
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


def human(d: Diagnosis, plain: bool) -> str:
    color = (
        not plain
        and sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
    )
    width = max(24, shutil.get_terminal_size().columns)
    lines = []

    def line(content: str, tone: str = "", wrap: bool = True) -> None:
        content = safe(content)
        for part in (
            textwrap.wrap(
                content,
                width,
                subsequent_indent="  ",
                break_on_hyphens=False,
                replace_whitespace=False,
            )
            if wrap
            else [content]
        ):
            lines.append(f"\033[{tone}m{part}\033[0m" if color and tone else part)

    colors = {"PASS": "32", "DENIED": "31", "INCONCLUSIVE": "33"}
    line(f"BindWhy {__version__}   {d.verdict.value}", colors[d.verdict.value])
    if d.blockers or d.findings:
        line("Root cause" if d.blockers else "Inspection incomplete", "1;37")
    for finding in d.blockers or d.findings[-2:]:
        line(f"{finding.code}  {finding.path}", "31" if d.blockers else "33")
        line(finding.detail, "1;37")
    line(f"Container    {d.request.container}  {d.state}", "34")
    line(f"Operation    {d.operation.upper()}  {d.request.path}")
    if d.identity:
        p = d.identity
        line(
            f"Process      PID {p.pid}  UID {p.uid}  GID {p.gid}  groups {list(p.groups)}  CapEff {p.caps:x}"
        )
    if d.assumed:
        line(f"Assumed user {d.assumed}", "33")
    if d.mount:
        m = d.mount
        line(
            f"Mount        {m.source} -> {m.destination} ({'rw' if m.rw else 'ro'} {m.filesystem or 'configured'})",
            "34",
        )
    if d.evidence:
        line("Evidence", "1;37")
    for e in d.evidence:
        if e.status in ("PROCESS_METADATA", "FILESYSTEM_METADATA", "INODE_METADATA"):
            continue
        if e.status != "DENIED" and e.path != d.assumed:
            line(f"{e.status:<12} {e.path}  {e.detail}", colors.get(e.status, "33"))
    for reason in d.limitations:
        if not any(f.detail == reason for f in d.findings):
            line(reason, "33")
    for fix in d.recommendations:
        line(fix.explanation, "1;37")
        if fix.command:
            line(fix.command, "1;37", False)
    if (
        d.request.container
        and d.request.path
        and d.request.path.isprintable()
        and d.request.container.isalnum()
        and d.state == "running"
    ):
        import shlex

        args = [
            "bindwhy",
            d.request.container,
            d.request.path,
            "--" + d.request.operation,
        ]
        if d.request.pid:
            args.extend(["--pid", str(d.request.pid)])
        if d.request.user:
            args.extend(["--user", d.request.user])
        line("Verify       " + shlex.join(args), "1;37", False)
    line("No files or permissions were modified.", wrap=False)
    return "\n".join(lines)


def emit(d: Diagnosis, machine: bool, plain: bool) -> int:
    output = (
        json.dumps(document(d), ensure_ascii=True, allow_nan=False)
        if machine
        else human(d, plain)
    )
    print(
        output.encode(sys.stdout.encoding or "ascii", "backslashreplace").decode(
            sys.stdout.encoding or "ascii"
        )
    )
    return EXIT[d.verdict]
