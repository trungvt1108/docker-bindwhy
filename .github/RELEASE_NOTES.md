# BindWhy v0.1.0

Docker permission denied? Find out why.

BindWhy explains Linux Docker bind mount access using live process credentials, verified mount and inode metadata, access ACLs and directory traversal. It displays a reviewable minimal permission suggestion when the evidence supports one. It never applies a repair.

## Installation

Install the attached wheel in a clean environment on the native Linux Docker host.

```sh
pipx install ./docker_bindwhy-0.1.0-py3-none-any.whl
bindwhy CONTAINER /data/uploads --write
docker-bindwhy --help
```

## Verification

The local Debian 13 / ext4 lab used Docker 26.1.5, Linux 6.12 and Python 3.13 under two QEMU TCG CPUs. It completed 40 Docker cases, 45 phases and two kernel controls with zero skips. Among 35 eligible permission decisions, TP/TN/FP/FN were 18/17/0/0. Primary reason and exact path matched 18/18 denials. Both repair controls succeeded with zero unexpected permission expansion. These results describe the tested corpus.

Thirty cold CLI samples per verdict followed a warm-up. PASS median/p95 was 4010.081/4866.821 ms (4.010081/4.866821 seconds), DENIED 3677.612/4619.634 ms and INCONCLUSIVE 2401.616/2978.374 ms. Emulated CPU timings are environment-specific. See docs/benchmark.md for denominators and separate resolver measurements.

The release workflow tests the attached distribution before publishing it. SHA256SUMS identifies its exact bytes.

## Known limitations

Requires native Linux, a trusted local rootful Docker Engine and readable host procfs. Docker Desktop, rootless or translated user namespaces, network filesystems and unverified security policy require other evidence. Snapshots are non-atomic. Docker subprocess output is size-checked after capture. Review executable trust and every suggested host path before elevated use. A permission diagnosis cannot guarantee an application's later syscall.
