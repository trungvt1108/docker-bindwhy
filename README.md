# BindWhy

**Docker permission denied? Find out why.**

Find the first permission check that stops a container from using a Linux bind mount. BindWhy reads Docker metadata, live process credentials and the host filesystem. It never applies a fix.

![UID 33 fails to reach a mode 0777 uploads directory because its parent blocks traversal](docs/assets/demo.gif)

## Installation

Use Python 3.10+ on the native Linux Docker host.

```sh
pipx install docker-bindwhy
bindwhy nextcloud /data/uploads --write
```

Or run it with uv.

```sh
uvx docker-bindwhy nextcloud /data/uploads --write
```

Version 0.1.0 is available on [PyPI](https://pypi.org/project/docker-bindwhy/) and [GitHub Releases](https://github.com/trungvt1108/docker-bindwhy/releases/tag/v0.1.0).

### Installation from source

Use a reviewed checkout on the Linux Docker host.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
source .venv/bin/activate
```

You can also install a locally built wheel with `pipx install "$PWD"/dist/*.whl`. The package name is **docker-bindwhy**. The commands `bindwhy`, `docker-bindwhy` and `python -m bindwhy` share the same entry point.

## Quick start

Use Python 3.10+ and Docker Engine 25+ on the native Linux host. Choose a bind mount and an absolute path as seen by the process. A host with readable Docker and procfs metadata gives the most complete result.

```sh
bindwhy nextcloud /data/uploads --write
bindwhy nextcloud /data/uploads/photo.jpg --read --user 33:33
```

### Actual terminal output

The [disposable Docker fixture](docs/testing.md#live-demo) runs as UID 33. The uploads directory has mode 0777. Its parent has mode 0700 and belongs to UID 1000.

```text
$ bindwhy bwdemo /data/uploads --write
BindWhy 0.1.0   DENIED
Root cause
PARENT_TRAVERSAL_DENIED  /data
UID 33 cannot traverse /data. 1000:1000 0700 OTHER --- mask rwx effective --- needs --x
```

The process needs search permission on `/data` before it can reach `uploads`. Review the suggested ACL against the host inode, then repeat the diagnosis and the application operation.

<details>
<summary>Unsupported platform example</summary>


Captured from the local Windows pre-release build with `bindwhy nextcloud /data/uploads --write --plain` (exit 2).

```text
BindWhy 0.1.0   INCONCLUSIVE
Inspection incomplete
UNSUPPORTED_PLATFORM  /data/uploads
Run on native Linux with local Docker Engine.
Container    nextcloud
Operation    WRITE  /data/uploads
Resolve the reported limitation before retrying.
No files or permissions were modified.
```

</details>

## How it works

BindWhy matches Docker's bind configuration to mount IDs and inodes visible from a live host PID. It follows links from the container root, evaluates directory search in order, then checks the requested operation against filesystem IDs, supplementary groups, capabilities, mode, access ACL and relevant mount and inode flags. [Architecture and decision order](docs/architecture.md).

| Flag | Access checked |
| --- | --- |
| `--read` (default) | Read contents or list a directory. Looking up children also needs search. |
| `--write` | Write an existing file. For a directory, create a fresh child. |
| `--create` | Create a regular file at a new path. Supply the new filename. |
| `--delete` | Unlink a regular file, subject to parent and sticky directory checks. |
| `--exec` | Execute permission and mount policy for a regular file. The inspector never launches it. |

## Select a process

```sh
docker top nextcloud -o pid,uid,gid
bindwhy nextcloud /data/uploads --write --pid 1234
bindwhy nextcloud /data/uploads --write --user 33
```

Replace 1234 with a **host PID** from the first command. A root supervisor and its worker can have different access. Numeric `--user UID[:GID]` filters live filesystem credentials. Matching processes must agree on groups and capabilities. Use `--pid` to resolve ambiguity.

### Inspect exited containers

Use the same command on a stopped container. The mount source and numeric configured user can guide investigation. An assumed user lacks observed groups and effective capabilities, so the verdict is inconclusive. BindWhy leaves lifecycle control to the operator.

### Root versus non-root inspection

Start as your normal user. Docker socket access grants substantial host authority. Reading another process's root and mode-000 inodes often requires elevated access. Check the executable, its interpreter, packages and parent directories before using an administrator-managed installation.

```sh
command -v bindwhy
sudo -- /opt/bindwhy/bin/bindwhy nextcloud /data/uploads --write
```

Substitute the verified absolute path. A private pipx installation may fall outside sudo's secure path. `sudo env "PATH=$PATH" bindwhy nextcloud /data/uploads --write` is suitable only when every PATH entry and the entire installation are trusted by root. User-writable directories introduce code execution risk. Check the selected Docker context under that account.

## Why Docker says Permission Denied

A UID that owns a mode 0077 file uses its empty owner bits. Matching the group or seeing a permissive other class gives no second chance. See F02 in the [case manifest](tests/fixtures/cases.py).

## Docker bind mount permissions explained

A bind exposes the source inode at a new location. Only container ancestors require traversal by the worker. A read-only nested mount can block a write even under a writable parent. See F05 and F06.

## Fix Docker volume permissions without chmod 777

Start with the first blocker. For example, if UID 33 owns a mode 0400 regular file and only needs write access, the owner can review `chmod u+w -- /srv/app/file`. A named ACL can grant a single UID traversal on a directory. Inspect the numeric access ACL first and check the impact of the mask on every group-class entry. BindWhy only displays a command after modeling the local check. It never applies it.

### Re-verification

After an approved change, rerun the same operation with the same worker and verify with the application. Another component may now be reachable. F12 repeats the syscall independently in an isolated test tree.

## Docker non-root user cannot write to mounted directory

For an upload to a directory, a worker needs both write and search. Use `--write` on the existing directory or `--create` on a fresh filename. A named entry of rwx with a mask of r-x leaves the worker unable to write (F03).

## UID and GID mismatch between host and container

Compare numeric filesystem IDs with the host inode. Supplementary groups can grant access even when the primary GID differs (F07). Root with dropped capabilities still faces DAC checks (F04).

## Why a writable directory still returns Permission Denied

F01 puts a 0777 uploads directory beneath a 0700 parent owned by another UID. Lookup stops before the worker reaches uploads. Inspect the parent for missing search permission. For deletion, check sticky directory ownership as well (F08).

## JSON and exit codes

```sh
bindwhy nextcloud /data/uploads --write --json
```

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | PASS | Observed checks in scope permit the operation. |
| 1 | DENIED | A specific permission check blocks access. |
| 2 | INCONCLUSIVE | A required fact is missing, unsupported or ambiguous, or the request is invalid. |

Use `--plain` for plain text. Pipes and `NO_COLOR` also suppress styling. [JSON contract](docs/json.md).

## Known limitations

The model covers local Linux binds. Docker Desktop, WSL, network filesystems, rootless daemons and user namespace translation require other evidence. A permission check cannot guarantee an application's next syscall. See [scope and races](docs/limitations.md).

## Security model

The CLI reads selected metadata and proposes local changes for review. It never executes a repair or a container command. Review any host path against the current inode and every bind alias. Treat JSON as potentially sensitive. [Security policy](SECURITY.md).

## Benchmarks and testing

The [native runner](docs/testing.md#native-linux-lab) compares each diagnosis with an independent syscall or inspection control. It reports denial accuracy and cold CLI latency separately. The [case catalog](tests/fixtures/cases.py) includes immutable files, ACL repairs, sticky directories and a real noexec mount.

Use [the native lab guide](docs/testing.md) for unit tests, real syscalls, ACL requirements, performance measurements and recording. See [Contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
