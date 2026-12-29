# Local verification

The 0.1.0 candidate completed 40 native Docker cases, 45 recorded phases and two additional kernel integration controls. Pytest reported 42 passed, zero failures and zero skips. Independent evidence verification passed against the tested wheel.

The lab was a disposable Debian 13 guest with Linux 6.12.122+deb13-cloud-amd64, Python 3.13.5, Docker 26.1.5 and ext4. QEMU TCG emulated two CPUs. No guest network interface was present. These measurements describe that emulated lab.

| Measure | Observed |
| --- | --- |
| Eligible syscall phases | 35 |
| Inspection and lookup controls excluded from confusion matrix | 10 |
| TP / TN / FP / FN | 18 / 17 / 0 / 0 |
| Precision / recall / F1 | 1.0 / 1.0 / 1.0 |
| Decision coverage of eligible phases | 100% |
| Correct primary reason and exact path on denials | 18 / 18 |
| INCONCLUSIVE across all recorded phases | 10 / 45 |
| Verified safe repairs | 2 / 2 |
| Unexpected permission expansion | 0 |

Positive means an independently denied operation. The controls include observer failures, stopped or restarting containers, ambiguous workers and lookup failures. The tested set is finite and fixture-defined.

Each latency group contains 30 fresh CLI processes after one discarded warm-up. OS caches were warm. Fixture setup and the independent syscall were excluded.

| Verdict | n | Minimum ms | Median ms | P90 ms | P95 ms | Maximum ms |
| --- | --- | --- | --- | --- | --- | --- |
| PASS | 30 | 3009.221 | 4010.081 | 4714.351 | 4866.821 | 5416.399 |
| DENIED | 30 | 2955.658 | 3677.612 | 4294.326 | 4619.634 | 4854.471 |
| INCONCLUSIVE | 30 | 2130.838 | 2401.616 | 2970.141 | 2978.374 | 3078.310 |

Separate in-process profiles, one per group, recorded cumulative environment discovery, Docker configuration, process selection and resolver time. Median values were 688.280, 1217.307, 604.792 and 23.673 ms respectively. Component timings include repeated checks and can overlap. Peak child RSS was 55004 KiB and includes fixture tools.

A supplemental namespace probe on the Desktop Linux backend matched 20 independent observations. Its resolver-only median was 2.897 ms and p95 was 8.029 ms. It excludes local-daemon discovery, process selection and CLI startup.

The tested wheel SHA-256 is 3e2bba33a322911c1931f1d40f910ce8a2d77e3b97742dc0e7b562c9da1e8cef. Raw evidence, host paths and examples remain private. The [testing guide](testing.md) describes reproduction and evidence verification. Hosted CI and public package installation remain pending.
