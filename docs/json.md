# JSON schema 1.0

One UTF-8 JSON document per invocation with --json. Help and version are informational commands. Consumers should allow additional reason codes and inspect exit_code before acting. The compatibility test in [test_cli.py](../tests/unit/test_cli.py) locks the top-level keys and identity shape.

| Field | Type and interpretation |
| --- | --- |
| schema_version, version | Strings for the wire contract and installed distribution |
| request | Object with container, path, operation, nullable pid and user |
| container_id, state, assumed | Strings. Empty when absent. Assumed is a numeric configuration hint. |
| operation | String for the effective operation, including create file for a directory write |
| identity | Null or integer uid, gid, caps and host pid, plus integer arrays groups, uids and gids. The fourth UID and GID are filesystem IDs. |
| mount | Null or destination, source, kind, rw, flags, filesystem and mount_id. Blank filesystem and zero mount ID mean configuration only. |
| evidence | Array of path, status, detail and provenance strings. Each record describes one observation or unavailable check. |
| findings, blockers | Arrays of code, path and detail. Blockers are the confirmed subset. Examples include PARENT_TRAVERSAL_DENIED, ACL_MASK_RESTRICTED and READ_ONLY_MOUNT. |
| recommendations | Array of explanation and command strings. Empty command requests manual review. Never auto-execute. |
| limitations | Array of human-readable strings |
| verdict, exit_code | PASS and 0, DENIED and 1, or INCONCLUSIVE and 2 |

Path and host names can be sensitive. Consumers should quote strings for the output language and handle escaped control characters as data.
