# Reproduce the checks

Use a fresh development environment. Python snapshot tests and boundary tests are separate from live permission checks.

```sh
python -m pip install -e ".[dev]"
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest tests/unit -ra
python -m pytest -ra --cov=bindwhy --cov-report=term-missing
python -m build
python -m twine check --strict dist/*
python scripts/check_dist.py
python scripts/smoke.py
```

## Native Linux lab

Use an isolated, disposable Linux VM with a local system Docker Engine 25+, root-readable host procfs, a native /tmp filesystem supporting access ACLs, xattrs, immutable attributes and executable test files. Use an administrator-reviewed checkout and interpreter accessible to an unprivileged test process. The runner needs the acl and e2fsprogs tools, an image pull, ordinary container capabilities and authority to set the immutable flag on one temporary file. A restricted runner can block F14. Preserve its policy and report the limitation.

```sh
sudo apt-get update
sudo apt-get install -y acl e2fsprogs util-linux
python3 -m venv /opt/bindwhy-check
/opt/bindwhy-check/bin/python -m pip install pytest pytest-cov hypothesis
/opt/bindwhy-check/bin/python -m pip install --no-deps --no-index "$PWD"/dist/*.whl
BINDWHY_TMP=/var/tmp bash scripts/native.sh /opt/bindwhy-check/bin/python "$PWD"/dist/*.whl
/opt/bindwhy-check/bin/python scripts/evidence.py local_verification/runs/* dist/*.whl
```

Run the lab block as root in a clean, reviewed checkout with one wheel in dist, an empty local_verification/runs directory and a trusted Docker client. An offline lab can preload python:3.12.10-slim-bookworm. Use a root-owned venv in the disposable host. The native script fetches the lab image, runs the integration marker with opt-in enabled and checks the JUnit result for actual case execution. The default unprivileged suite skips native cases explicitly. The acceptance script fails when any mandatory case is missing or skipped.

## Independent controls

Each [case](../tests/fixtures/cases.py) defines ownership, flags, operation, expected errno and expected reason. The [runner](../tests/integration/test_docker.py) creates a private temporary tree and UUID container with networking disabled. It checks configured mode and ID, ACL setup where applicable and effective process credentials. It fingerprints the host tree before and after inspection. A [separate process](../tests/fixtures/oracle.py) waits for a signal and uses real open, create, unlink or exec on a harmless fixture. The kernel check follows the diagnosis for mutating probes. F12 and F15-safe first observe EACCES on a write-only open, then diagnose, check the exact numeric ACL change, diagnose again and independently reopen the file. Repaired cases use a validated argument list, a fixed test-side ACL change and another diagnosis and syscall. Cleanup removes only the recorded container and test tree. A timeout, missing executable, mismatched credentials or unexpected errno fails setup or evaluation.

| Cases | Subject |
| --- | --- |
| F01–F04 | Unsearchable parent, owner priority, ACL mask, root capability control |
| F05–F08 | Nested binds and links, read-only operations, supplementary groups, sticky unlink |
| F09–F11 | Exited and restarting state, unprivileged observer, multiple credentials |
| F12–F13 | Numeric ACL repair and repeat operation, rejection of remote context |
| F14–F16 | Immutable control, hostile filenames and ACL widening, create, execution and directory write |

F09, F10 and F13 assess inspection state. Broken links and loops are separate lookup failures. The worker selector in F11 uses host PID and numeric user. [Unit boundaries](../tests/unit/test_inspection.py) cover additional environment shapes. The release gate also checks two real kernel controls.

For an independent Linux kernel probe even under Desktop, run `python scripts/kernel_probe.py` with the test image already available. It transfers Python source over stdin, uses only private image storage and checks observed credentials, DAC, ACLs, sticky unlink, descriptor handling and a fixed ACL change. It exercises the engine separately from the daemon and bind mapping.

## Measurement

See [the observed local results](benchmark.md) for the tested environment, denominators and timings.

The [runner](../scripts/native.sh) checks ACL and immutable controls and the installed wheel, runs every required test and seals one private bundle. Each case writes an exclusive file after cleanup. Missing phases, unexpected tests, skips, retries and errors fail the gate. Keep examples, host paths, probe output and the unfiltered XML private.

From a checkout matching that run, use `python scripts/evidence.py local_verification/runs/RUN_ID dist/VERIFIED.whl` to recompute the summary. Preserve the original SHA256SUMS separately. The verifier checks for accidental corruption and stale inputs. A party with write access to everything can replace both data and checksums.

DENIED is positive. TP and TN count correct rejections and successful operations. FP means rejection of an allowed syscall. FN means permission granted for a denied one. Inspection controls and lookup errors appear in the excluded count. Decision coverage uses eligible syscall phases. Reason and path accuracy use actual denials. The repair denominator is the number of after phases. A zero denominator yields null.

Each timing class discards a warm-up and measures 30 fresh CLI processes from launch through JSON capture with warm OS caches. The missing leaf provides an inspection control. A separate cProfile observation per class measures cumulative time in environment discovery, Docker configuration, process selection and resolution, including repeat checks. Component timings can overlap and use an in-process interpreter. Child RSS includes fixture tools. Record the emulation or virtualization technology along with the environment file.

## Live demo

On a disposable Linux host with the verified CLI on a trusted PATH, run the capture as administrator. Render the saved PTY transcript in an ordinary account with Pillow, pyte and a monospace font. Supply a new absolute path for the recording. The script stops if Docker already owns the demo name. The container cannot reach the network. The fixture verifies the real touch failure and the parent traversal finding.

```sh
sudo bash scripts/demo.sh /var/tmp/bindwhy.raw
python scripts/render_demo.py /var/tmp/bindwhy.raw /path/to/mono.ttf
ffprobe -v error -show_entries stream=width,height,duration,nb_frames docs/assets/demo.gif
```

## Probe interpretation

The kernel probe includes a recommendation check before the F12 control. It validates the exact numeric ACL arguments against an independent expectation. It then sets the equivalent fixed binary xattr on a test-only inode. F12 in the native lab also validates the namespace-to-host projection and the real setfacl utility. Reserve end-to-end attribution claims for the native lab.

### Source and artifact consistency

Rerun the tests from the wheel after any change to Python code. A stale wheel picked up ahead of the checkout can make the same source appear to behave differently. Check `python -c "import bindwhy; print(bindwhy.__file__)"` from outside the source tree and compare its distribution version with the archives.

## Independent Docker namespace checks

These supplemental probes run on a Linux Docker backend even when the host-side inspector cannot access the daemon's procfs. Run only with a trusted local daemon, disposable storage and the lab image above. Before running them verify the active Docker context and endpoint. The mount scripts require a local system Engine using its default volume directory.

```sh
python scripts/kernel_probe.py
python scripts/mount_controls.py
python scripts/namespace_probe.py --examples
```

The first script uses private image storage. The second and third create random volumes, bind only their freshly allocated data and clean up by recorded ID. The third queries real Docker bind metadata and provides the same disposable source at its daemon path in a separate namespace so inode comparison is possible. It grants SYS_PTRACE to the disposable observer to read its UID-changing children in its private PID namespace. The evaluated child reports zero capabilities. The supervisor reads credentials, pins the namespace tree, evaluates the live snapshot and releases the child for the syscall. The child returns errno without using the evaluator. A fixed test xattr is applied between the before and after controls on one private inode.

These checks deliberately isolate traversal and the engine from local-daemon and host PID discovery. The examples option calls the human and JSON renderers on the actual observation. Mount paths are ephemeral. Timings cover one resolver invocation per case, including metadata and remediation decisions, excluding the Engine, identity collection, mount table parsing, formatting, fork and syscall. Median and nearest-rank p95 summarize this scope only. Native release verification still requires the CLI lab.
