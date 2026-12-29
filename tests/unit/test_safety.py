"""Guard runtime mutation boundaries separately from the fixture harness."""

import ast
from pathlib import Path

import pytest

import bindwhy

root = Path(bindwhy.__file__).parent


@pytest.mark.parametrize("source", sorted(root.glob("*.py")), ids=lambda f: f.name)
def test_metadata_only(source):
    code = ast.parse(source.read_text(encoding="utf8"))
    dangerous = {
        "chmod",
        "chown",
        "utime",
        "setxattr",
        "removexattr",
        "remove",
        "unlink",
        "rmdir",
        "write_text",
        "write_bytes",
        "popen",
        "system",
        "spawn",
        "execv",
        "kill",
        "truncate",
        "rename",
        "replace_file",
        "O_WRONLY",
        "O_RDWR",
        "O_APPEND",
        "O_CREAT",
        "O_TRUNC",
    }
    for node in ast.walk(code):
        if isinstance(node, ast.Attribute):
            assert node.attr not in dangerous
        if isinstance(node, ast.keyword) and node.arg == "shell":
            assert isinstance(node.value, ast.Constant) and node.value.value is False
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "docker"
        ):
            assert isinstance(node.args[0], ast.Constant)
            assert node.args[0].value in {"container", "info", "context"}
            if node.args[0].value != "info":
                assert node.args[1].value == "inspect"
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
        ):
            assert node.args[1].value == "rb"
