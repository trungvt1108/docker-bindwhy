"""Negative controls for the private verifier. Generated rows never leave tmp_path."""

import copy
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from fixtures.cases import CASES, expectation, phases

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import evidence as audit


def samples():
    rows = []
    for case in CASES:
        for phase in phases(case):
            oracle, verdict, reason, where = expectation(case, phase)
            uid = 33 if case.label == "F11-worker" else case.uid
            groups = [1000] if case.label == "F07-yes" or case.gid == 1000 else []
            caps = {"F04-control": 2, "F08-cap": 8}.get(case.label, 0)
            ref = (
                [uid, 33 if case.label == "F11-worker" else case.gid, groups, caps]
                if verdict != "INCONCLUSIVE"
                else None
            )
            remedy = (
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
            rows.append(
                {
                    "case": case.label,
                    "phase": phase,
                    "oracle": oracle,
                    "expected_verdict": verdict,
                    "expected_code": reason,
                    "expected_path": where,
                    "operation": case.operation,
                    "status": "PASS",
                    "read_only": True,
                    "expanded": 0,
                    "expected_identity": ref,
                    "observed_identity": copy.deepcopy(ref),
                    "exit": {"PASS": 0, "DENIED": 1, "INCONCLUSIVE": 2}[verdict],
                    "verdict": verdict,
                    "ms": 1,
                    "verified_fix": phase == "after",
                    "errno": oracle if oracle.startswith("E") else None,
                    "remediation": remedy,
                    "actual_code": reason,
                    "actual_path": where,
                }
            )
    times = [
        {
            "verdict": v,
            "sample": i,
            "ms": 2,
            "peak_child_kib": 3000,
            "profile_ms": dict.fromkeys(
                ("environment", "configuration", "processes", "resolve"), 0.2
            )
            if i == 1
            else None,
        }
        for v in ("PASS", "DENIED", "INCONCLUSIVE")
        for i in range(1, 31)
    ]
    return rows, times


def test_null_denominator():
    assert audit.ratio(0, 0) is None


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "missing",
        "empty",
        "foreign",
        "truncated",
        "retry",
        "reversed",
        "wrong cause",
        "wrong location",
        "wrong status",
        "wrong actor",
        "modified",
        "unsafe",
        "bad time",
        "retry timing",
        "skip",
    ],
)
def test_negative_controls(mutation):
    rows, times = samples()
    assert audit.recompute(rows, times)["fp"] == 0
    first = rows[0]
    if mutation == "duplicate":
        rows.append(first)
    if mutation == "missing":
        rows.pop()
    if mutation == "empty":
        rows.clear()
    if mutation == "foreign":
        first["case"] = "unknown"
    if mutation == "truncated":
        times.pop()
    if mutation == "retry":
        rows[0] = rows[1]
    if mutation == "reversed":
        first["verdict"] = "PASS"
    if mutation == "wrong cause":
        first["actual_code"] = "MODE"
    if mutation == "wrong location":
        first["actual_path"] = "/data/uploads"
    if mutation == "wrong status":
        first["exit"] = 0
    if mutation == "wrong actor":
        first["observed_identity"][0] = 0
    if mutation == "modified":
        first["read_only"] = False
    if mutation == "unsafe":
        first["expanded"] = 1
    if mutation == "bad time":
        times[-1]["ms"] = float("nan")
    if mutation == "retry timing":
        times[0] = times[1]
    if mutation == "skip":
        first["status"] = "SKIP"
    with pytest.raises(ValueError):
        audit.recompute(rows, times)


@pytest.mark.parametrize(
    "change",
    [
        "stale",
        "retry",
        "skip",
        "failure",
        "error",
        "missing",
        "extra",
        "empty",
        "unclosed",
    ],
)
def test_exact_collection(tmp_path, change):
    path = tmp_path / "report.xml"
    suite = ET.Element("testsuite")
    for name in [
        *(f"test_docker[{c.label}]" for c in CASES),
        "test_metadata",
        "test_live_namespace_boundary",
    ]:
        ET.SubElement(suite, "testcase", name=name)
    ET.ElementTree(suite).write(path)
    audit.junit(path)
    if change in ("extra", "retry"):
        ET.SubElement(
            suite,
            "testcase",
            name=suite[0].get("name") if change == "retry" else "unknown",
        )
    if change == "stale":
        suite[-1].set("name", "old")
    if change == "skip":
        ET.SubElement(suite[0], "skipped")
    if change in ("failure", "error"):
        ET.SubElement(suite[0], change)
    if change == "missing":
        suite.remove(suite[0])
    if change == "empty":
        suite.clear()
    ET.ElementTree(suite).write(path)
    if change == "unclosed":
        path.write_text("<testsuite>")
    with pytest.raises((ValueError, ET.ParseError)):
        audit.junit(path)


def test_summary_and_checksum_tampering(tmp_path):
    run = tmp_path / ("a" * 32)
    run.mkdir()
    for n in audit.ARTIFACTS:
        (run / n).write_text("{}")
    (run / "SHA256SUMS").write_text(audit.sums(run))
    (run / "benchmark.json").write_text(json.dumps({"fp": 10}))
    with pytest.raises(ValueError, match="hash"):
        audit.check(run)
