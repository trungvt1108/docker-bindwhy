"""Exercise descriptor-relative resolution against procfs on Linux."""

import os
import sys

import pytest

from bindwhy.filesystem import flags, read_acl

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        sys.platform != "linux", reason="Requires Linux procfs and xattrs"
    ),
]


def test_metadata(tmp_path):
    from contextlib import ExitStack

    from bindwhy.resolver import mount_id, pinned, verify_host

    with ExitStack() as stack:
        fd = pinned(stack, str(tmp_path))
        assert mount_id(fd) > 0
        verify_host(str(tmp_path), fd)
        with os.scandir(tmp_path) as entries:
            assert list(entries) == []
        reader = os.open(tmp_path, os.O_RDONLY)
        try:
            assert read_acl(reader) == ()
            assert flags(reader)[0] is not None
        finally:
            os.close(reader)


def test_live_namespace_boundary(tmp_path):
    """A genuine namespace with no configured bind must remain unclassified."""
    from pathlib import Path

    from bindwhy.identity import credentials
    from bindwhy.models import AccessRequest, Diagnosis, InspectionError
    from bindwhy.mounts import mount_table
    from bindwhy.resolver import resolve

    pid = os.getpid()
    user = credentials(Path("/proc/self/status").read_text(), pid)
    root = tmp_path / "base"
    root.mkdir()
    file = root / "item"
    file.write_bytes(b"private")
    link = root / "current"
    link.symlink_to(file)
    snapshot = file.stat()
    d = Diagnosis(AccessRequest("self", str(link), "write"), identity=user)
    with pytest.raises(InspectionError) as failure:
        resolve(d, pid, mount_table(Path("/proc/self/mountinfo").read_text()), [])
    assert failure.value.code in ("NOT_BIND_MOUNT", "UNVERIFIED_MOUNT")
    assert (
        file.stat().st_ctime_ns == snapshot.st_ctime_ns
        and file.read_bytes() == b"private"
    )
