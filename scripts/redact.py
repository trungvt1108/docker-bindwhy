"""Project CI evidence onto a fixed scalar allowlist. Never forward raw fixture output."""

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def export(src, dest):
    suites = ET.Element("testsuites")
    tests = ET.SubElement(suites, "testsuite", name="Acceptance")
    state = "INCOMPLETE"
    if src.is_dir() and len(list(src.iterdir())) == 1:
        (run,) = src.iterdir()
        xml = run / "junit.xml"
        if xml.is_file():
            for i, test in enumerate(ET.parse(xml).findall(".//testcase")):
                node = ET.SubElement(tests, "testcase", name="fixture-" + str(i + 1))
                for status in ("failure", "error", "skipped"):
                    if test.find(status) is not None:
                        ET.SubElement(
                            node, status, message="Inspect the private runner log"
                        )
        if (run / "SHA256SUMS").exists() and not (run / "INVALID").exists():
            from evidence import check

            result = check(run)
            (dest / "benchmark.json").write_text(json.dumps(result, indent=2))
            state = "PASS"
    tests.set("tests", str(len(tests)))
    ET.ElementTree(suites).write(dest / "junit.xml")
    (dest / "status.txt").write_text(state + "\n")


if __name__ == "__main__":
    export(*map(Path, sys.argv[1:]))
