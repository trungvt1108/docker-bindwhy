# Scope of a diagnosis

Use a native Linux host with a local system Docker Engine and a visible initial procfs namespace. Python 3.10+ needs kernel support for pidfds, descriptor-relative operations and xattrs. Linux 5.10+ on x86-64 or arm64 is the intended test baseline. Docker Desktop, WSL shares, remote sockets, rootless mode, remapped IDs and separate user namespaces break assumptions about PID or inode identity. Named volumes and paths outside verified binds are outside scope.

The filesystem allowlist includes ext2/3/4, XFS, Btrfs, overlay and tmpfs. NFS, CIFS, FUSE, Windows shares, pseudo-filesystems and unverified submounts get exit 2. Use a native ACL-capable filesystem. Unsupported inode ioctls make applicable mutation checks inconclusive. Append-only, special files, symlink unlink, sticky world-writable symlink traversal and custom policies require review.

Enforcing SELinux and unknown AppArmor profiles prevent a conclusive result. The standard docker-default label permits a scoped DAC and mount assessment for ordinary application data. A local profile with the same label can still impose extra policy. The inspector cannot prove policy contents. Seccomp filters, Landlock, process-specific executable transitions and custom LSM rules can affect actual operations.

Select a host PID for multiple identities. Workers can change credentials between observations. Thread-specific credentials, transient processes, idmapped mounts outside normal Docker configuration, unusual runtime roots, quotas, leases, text-busy files, path replacement and races can change outcomes. Inspect a stable trusted local tree. Snapshot comparisons reduce races without making them atomic. Protected regular-file creation over existing files is outside the create contract. Execution checks cover permissions only. The loader, interpreter, binary format and libraries can still fail. File creation can encounter quotas or limits and default ACLs can affect the resulting mode.

An inspector may need read access even when testing a write-only subject. A stopped container supplies configured mounts and a possible numeric identity. Retry with live worker evidence to check an effective mount. The name of a configured user is never resolved on the host.

## v0.1.0 hardening backlog

Snapshot validation detects many process, mount and inode changes. It cannot make observation and a later application syscall atomic. Recheck the selected process and host inode before manually applying a suggestion, then repeat the application operation.

Docker CLI output limits are checked after subprocess capture. They prevent interpreting oversized metadata but do not impose a strict allocation ceiling while capturing it. The supported threat model requires a trusted local Docker Engine and trusted system executables. Bounded streaming capture is a future hardening item. Treat an untrusted daemon as outside this release's supported environment.
