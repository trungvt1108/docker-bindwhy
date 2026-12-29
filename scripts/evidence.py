"""Recompute native acceptance from the independent contract and sealed observations."""

from __future__ import annotations

import hashlib
import json
import math
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "scripts"))
from fixtures.cases import CASES, expectation, phases
from timing import stats

ARTIFACTS = (
    "environment.json",
    "manifest.json",
    "results.jsonl",
    "timing.jsonl",
    "benchmark.json",
    "benchmark.md",
    "junit.xml",
    "coverage.xml",
    "commands.log",
)


def inventory():
    digest = hashlib.sha256()
    for pattern in (
        "src/bindwhy/*.py",
        "scripts/*.py",
        "scripts/*.sh",
        "tests/**/*.py",
        "pyproject.toml",
        "MANIFEST.in",
    ):
        for p in sorted(ROOT.glob(pattern)):
            digest.update(
                p.relative_to(ROOT).as_posix().encode()
                + b"\\0"
                + p.read_bytes().replace(b"\\r\\n", b"\\n")
                + b"\\0"
            )
    return digest.hexdigest()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def catalog():
    return {c.label: list(phases(c)) for c in CASES}


def junit(path):
    data = ET.parse(path)
    tests = data.findall(".//testcase")
    ids = [node.attrib["name"] for node in tests]
    required = ["test_docker[" + label + "]" for label in catalog()] + [
        "test_metadata",
        "test_live_namespace_boundary",
    ]
    require(
        Counter(ids) == Counter(required),
        "JUnit inventory differs from mandatory collection",
    )
    require(
        not any(
            n.find(tag) is not None
            for n in tests
            for tag in (
                "error",
                "skipped",
                "failure",
                "rerunFailure",
                "flakyFailure",
                "rerunError",
            )
        ),
        "JUnit failure, skip or retry",
    )
    require(
        not any(
            int(s.get(k, 0))
            for s in data.iter("testsuite")
            for k in ("errors", "skipped", "failures")
        ),
        "JUnit counts indicate missing evidence",
    )


def ratio(a, b):
    return a / b if b else None


def duration(n):
    require(type(n) in (int, float) and math.isfinite(n) and n > 0, "Bad latency")
    return n


def recompute(rows, times):
    wanted = {(c.label, phase): c for c in CASES for phase in phases(c)}
    require(
        len(wanted) == sum(len(phases(c)) for c in CASES)
        and len(CASES) == len(catalog()),
        "Duplicate manifest labels",
    )
    require(
        Counter((r["case"], r["phase"]) for r in rows) == Counter(wanted.keys()),
        "Missing, repeated or foreign phase",
    )
    counts = Counter()
    rerun_keys = set()
    for r in rows:
        key = r["case"], r["phase"]
        require(key not in rerun_keys, "Retry inside evidence")
        rerun_keys.add(key)
        case = wanted[key]
        oracle, verdict, code, path = expectation(case, key[1])
        require(
            (
                r["oracle"],
                r["expected_verdict"],
                r["expected_code"],
                r["expected_path"],
                r["operation"],
            )
            == (oracle, verdict, code, path, case.operation),
            "Fixture contract changed",
        )
        require(
            r["status"] == "PASS" and r["read_only"] is True and r["expanded"] == 0,
            "Invalid fixture or safety control",
        )
        if verdict == "DENIED":
            require(bool(code) and path.startswith("/"), "Denial missing attribution")
        require(r["expected_identity"] == r["observed_identity"], "Credential mismatch")
        require(
            r["exit"] == {"PASS": 0, "DENIED": 1, "INCONCLUSIVE": 2}[r["verdict"]],
            "Wrong exit status",
        )
        duration(r["ms"])
        require(
            r["verified_fix"] == (key[1] == "after"), "Missing post-fix verification"
        )
        require(
            r["errno"] == (oracle if oracle.startswith("E") else None), "Wrong errno"
        )
        if r["verified_fix"]:
            counts["repairs"] += 1
        must_fix = (
            case.label
            in {
                "F01-parent",
                "F02-owner",
                "F03-mask",
                "F04-drop",
                "F07-no",
                "F10-subject",
                "F11-worker",
                "F12-fix",
                "F15-safe",
                "F16-noexec",
            }
            and verdict == "DENIED"
        )
        require(r["remediation"] is must_fix, "Wrong remediation decision")
        if verdict == "INCONCLUSIVE":
            counts["observer_or_lookup"] += 1
        else:
            require(r["expected_identity"] is not None, "Missing syscall subject")
            actor = r["observed_identity"]
            require(
                actor[3] == {"F04-control": 2, "F08-cap": 8}.get(case.label, 0)
                and (
                    (1000 in actor[2]) == (case.label == "F07-yes" or case.gid == 1000)
                ),
                "Wrong observed groups or effective capabilities",
            )
            uid = 33 if case.label == "F11-worker" else case.uid
            require(
                r["expected_identity"][:2]
                == [uid, 33 if case.label == "F11-worker" else case.gid],
                "Unexpected syscall subject",
            )
            counts["eligible"] += 1
            if r["verdict"] != "INCONCLUSIVE":
                counts[
                    ("t" if r["verdict"] == verdict else "f")
                    + ("p" if r["verdict"] == "DENIED" else "n")
                ] += 1
            if verdict == "DENIED":
                counts["positives"] += 1
                counts["cause"] += r["actual_code"] == code
                counts["path"] += r["actual_path"] == path
        counts["unknown"] += r["verdict"] == "INCONCLUSIVE"
        require(
            (r["verdict"], r["actual_code"], r["actual_path"]) == (verdict, code, path),
            "Wrong verdict or attribution",
        )
    classes = ("PASS", "DENIED", "INCONCLUSIVE")
    require(
        Counter((r["verdict"], r["sample"]) for r in times)
        == Counter((v, i) for v in classes for i in range(1, 31)),
        "Timing set is incomplete or duplicated",
    )
    components = ("environment", "configuration", "processes", "resolve")
    profiles = [item for item in times if item["sample"] == 1]
    for sample in times:
        require(
            type(sample["peak_child_kib"]) is int and sample["peak_child_kib"] > 0,
            "Missing RSS",
        )
        if sample["sample"] == 1:
            require(set(sample["profile_ms"]) == set(components), "Missing profile")
        else:
            require(sample["profile_ms"] is None, "Unexpected profile")
    tp, tn, fp, fn = [counts[k] for k in ("tp", "tn", "fp", "fn")]
    return {
        "status": "PASS",
        "cases": len(CASES),
        "phases": len(rows),
        "executed": len(rows),
        "passed": len(rows),
        "failed": 0,
        "skipped": 0,
        "blocked": 0,
        "eligible": counts["eligible"],
        "excluded": counts["observer_or_lookup"],
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "inconclusive_rate": ratio(counts["unknown"], len(rows)),
        "decision_coverage": ratio(tp + tn + fp + fn, counts["eligible"]),
        "root_cause_accuracy": ratio(counts["cause"], counts["positives"]),
        "exact_path_accuracy": ratio(counts["path"], counts["positives"]),
        "primary_denials": counts["positives"],
        "safe_fix_rate": ratio(
            counts["repairs"], sum("after" in phases(c) for c in CASES)
        ),
        "verified_repairs": counts["repairs"],
        "unexpected_expansion": sum(r["expanded"] for r in rows),
        "peak_child_kib": max(item["peak_child_kib"] for item in times),
        "stage_profile_ms": {
            field: stats([duration(r["profile_ms"][field]) for r in profiles])
            for field in components
        },
        "cold_cli_ms": {
            v: stats([duration(r["ms"]) for r in times if r["verdict"] == v])
            for v in classes
        },
    }


def report(data):
    return (
        "# Native Docker benchmark\n\nEach sample includes a new Python process. The setup and oracle are excluded.\n\n"
        + "\n".join(
            f"- {name.replace('_', ' ')} = {value}"
            for name, value in data.items()
            if name != "cold_cli_ms"
        )
        + "\n\n| Verdict | n | Min | Median | P90 | P95 | Max |\n|---|---|---|---|---|---|\n"
        + "".join(
            "| "
            + label
            + " | "
            + " | ".join(str(round(x, 3)) for x in group.values())
            + " |\n"
            for label, group in data["cold_cli_ms"].items()
        )
    )


def load_rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf8").splitlines()]


def sums(folder):
    return "".join(f"{sha(folder / n)}  {n}\n" for n in ARTIFACTS)


def check(folder, wheel=None):
    require(
        {p.name for p in folder.iterdir()} == {*ARTIFACTS, "SHA256SUMS"}
        and all(p.is_file() and not p.is_symlink() for p in folder.iterdir()),
        "Unexpected files in evidence",
    )
    require(
        (folder / "SHA256SUMS").read_text() == sums(folder),
        "Distribution evidence hash mismatch",
    )
    manifest = json.loads((folder / "manifest.json").read_text())
    require(
        manifest["cases"] == catalog() and folder.name == manifest["run"],
        "Wrong run or manifest",
    )
    if wheel:
        require(sha(wheel) == manifest["wheel_sha256"], "Stale wheel")
    require(
        manifest.get("format") == 1
        and manifest["wheel_sha256"] == manifest.get("installed_sha256")
        and len(manifest["wheel_sha256"]) == 64,
        "Wheel identity mismatch",
    )
    env = json.loads((folder / "environment.json").read_text())
    require(
        all(
            env.get(field)
            for field in ("kernel", "engine", "python", "cpu", "filesystem", "os")
        ),
        "Incomplete environment",
    )
    require(
        manifest.get("source_sha256") == inventory(),
        "Source manifest differs from checkout",
    )
    require(
        ET.parse(folder / "coverage.xml").getroot().tag == "coverage",
        "Missing coverage",
    )
    require(
        "pytest exit 0" in (folder / "commands.log").read_text()
        and "timing exit 0" in (folder / "commands.log").read_text(),
        "Completion log is missing",
    )
    junit(folder / "junit.xml")
    rows = load_rows(folder / "results.jsonl")
    samples = load_rows(folder / "timing.jsonl")
    require(
        len(folder.name) == 32 and all(c in "0123456789abcdef" for c in folder.name),
        "Unexpected run ID",
    )
    require(all(r["run"] == folder.name for r in rows + samples), "Stale record")
    data = recompute(rows, samples)
    require(
        data == json.loads((folder / "benchmark.json").read_text())
        and report(data) == (folder / "benchmark.md").read_text(encoding="utf8"),
        "Summary mismatch",
    )
    return data


def seal(folder):
    junit(folder / "junit.xml")
    files = list((folder / "records").glob("*.json"))
    require({p.stem for p in files} == set(catalog()), "Case files incomplete")
    rows = []
    for p in sorted(files):
        group = json.loads(p.read_text())
        require(
            [r["phase"] for r in group] == catalog()[p.stem]
            and all(r["case"] == p.stem for r in group),
            "Phase mismatch",
        )
        rows.extend(group)
    timing = load_rows(folder / "timing.jsonl")
    data = recompute(rows, timing)
    for name, records in [("results.jsonl", rows), ("timing.jsonl", timing)]:
        dest = folder / name
        with dest.open("x" if name == "results.jsonl" else "w", encoding="utf8") as out:
            for r in records:
                print(json.dumps(dict(r, run=folder.name), allow_nan=False), file=out)
    (folder / "benchmark.json").write_text(json.dumps(data, indent=2) + "\n")
    (folder / "benchmark.md").write_text(report(data), encoding="utf8")
    (folder / "SHA256SUMS").write_text(sums(folder))
    for p in files:
        p.unlink()
    (folder / "records").rmdir()
    return check(folder)


if __name__ == "__main__":
    print(
        json.dumps(
            check(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None),
            indent=2,
        )
    )
