import json
import stat
from dataclasses import replace
from unittest.mock import patch

import pytest

from bindwhy.acl import parse_text
from bindwhy.cli import diagnose
from bindwhy.inspector import configuration
from bindwhy.models import (
    AccessRequest,
    Diagnosis,
    FileMetadata,
    InspectionError,
    MountInfo,
    ProcessIdentity,
    Verdict,
)
from bindwhy.remediation import suggest
from bindwhy.resolver import walk

who = ProcessIdentity(33, 33, (), 0, 107)
request = AccessRequest("app", "/data/item", "write")
mount = MountInfo("/data", "/srv")
file = FileMetadata(
    request.path,
    1000,
    1000,
    stat.S_IFREG | 0o630,
    acl=(),
    flags=0,
    mount=mount,
    host="/srv/item",
)


@pytest.mark.parametrize(
    "path", ["/data/file/.", "/data/file/..", "/data/file/", "/data/link/.."]
)
def test_directory_required_for_final_search(path):
    def require_directory(component):
        if component == "/data/file":
            raise InspectionError("NOT_DIRECTORY", component)

    with pytest.raises(InspectionError, match="file"):
        walk(
            path,
            lambda p: "file" if p == "/data/link" else None,
            search=require_directory,
        )


def test_dotdot_still_requires_search():
    def guard(p):
        if p == "/data/blocked":
            raise PermissionError

    with pytest.raises(PermissionError):
        walk("/data/blocked/../item", lambda _: None, search=guard)


def test_mask_cannot_reactivate_unrequested_write():
    acl = parse_text("user::rw-\nuser:33:rwx\ngroup::---\nmask::--x\nother::---")
    d = Diagnosis(request, Verdict.DENIED, who, mount)
    cmd = suggest(d, replace(file, mode=0o610, acl=acl), 2).command
    assert "u:33:rwx,m::-wx" in cmd


def test_directory_acl_does_not_narrow_default_inheritance():
    d = Diagnosis(request, Verdict.DENIED, who, mount)
    assert not suggest(
        d, replace(file, mode=stat.S_IFDIR | 0o777, host="/srv/./"), 1
    ).command


def test_reject_non_boolean_mount():
    data = [
        "a" * 64,
        "/app",
        "running",
        100,
        "33:33",
        [{"Type": "bind", "Source": "/srv", "Destination": "/data", "RW": "false"}],
        "",
        "",
    ]
    with (
        patch("bindwhy.inspector.docker", return_value=json.dumps(data)),
        pytest.raises((ValueError, InspectionError)),
    ):
        configuration(Diagnosis(request))


def test_unknown_does_not_keep_stale_blockers():
    d = Diagnosis(request, Verdict.DENIED, who, mount)
    from bindwhy.engine import deny

    deny(d, file, "READ_ONLY_MOUNT", "Read-only")
    d.unknown("PROCESS_CHANGED", "Retry")
    assert not d.blockers


def test_unsupported_platform_does_not_suggest_pid():
    with patch(
        "bindwhy.cli.inspect",
        side_effect=InspectionError("UNSUPPORTED_PLATFORM", "Use native Linux."),
    ):
        d = diagnose(request)
    assert "--pid" not in d.recommendations[0].explanation


def test_invalid_api_response_is_sanitized():
    with patch("bindwhy.cli.inspect", side_effect=RuntimeError("SECRET")):
        d = diagnose(request)
    assert d.verdict == Verdict.INCONCLUSIVE and "SECRET" not in repr(d)


@pytest.mark.parametrize(
    "low,high,expected",
    [
        ("1.24", "1.44", "1.44"),
        ("1.47", "1.53", "1.53"),
        ("1.52", "1.51", None),
        ("1.20", "1.41", None),
        ("1.32", "evil", None),
    ],
)
def test_compatible_api_range(low, high, expected):
    from bindwhy.inspector import negotiate

    if expected:
        assert negotiate(low, high) == expected
    else:
        with pytest.raises(InspectionError):
            negotiate(low, high)


def test_masked_target_and_unrelated_hidden_bits():
    acl = parse_text(
        "user::rw-\nuser:33:rwx\nuser:55:rw-\ngroup::---\nmask::r--\nother::---"
    )
    d = Diagnosis(request, Verdict.DENIED, who, mount)
    assert not suggest(d, replace(file, mode=0o640, acl=acl), 2).command


def test_read_only_proposal_unavailable_when_host_alias_has_dot():
    d = Diagnosis(request, Verdict.DENIED, who, mount)
    assert not suggest(
        d, replace(file, host="/srv/./item", mode=stat.S_IFREG | 0o600), 2
    ).command


def test_named_user_hidden_bits_must_not_be_unmasked_by_other():
    acl = parse_text("user::rw-\nuser:88:rwx\ngroup::---\nmask::r--\nother::--x")
    d = Diagnosis(request, Verdict.DENIED, who, mount)
    assert not suggest(d, replace(file, mode=0o641, acl=acl), 2).command


def test_ordinary_user_metadata_timing_race():
    from bindwhy.identity import select

    with pytest.raises(InspectionError):
        select(request, [who, replace(who, pid=200, uids=(0, 0, 0, 33))])
