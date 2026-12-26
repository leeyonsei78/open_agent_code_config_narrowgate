#!/usr/bin/env python3
"""Run the Phase 0 checks and write results/phase0/phase0_checks.json.

Steps
1. Run pytest (JUnit XML into a temp file) with NARROWGATE_PHASE0_REPORT set so
   tests/test_lattice_props.py writes its Hypothesis draw statistics.
2. Parse JUnit totals (tests / failures / errors / skipped / time).
3. Compute SHA-256 of docs/PREREGISTRATION.md and the key Phase 0 artefacts.
4. Write results/phase0/phase0_checks.json (sorted keys, deterministic) and
   print a summary.  Exit code = pytest exit code.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KEY_FILES = (
    "docs/PREREGISTRATION.md",
    "docs/PREREGISTRATION.sha256",
    "docs/FORMAL_MODEL.md",
    "docs/THREAT_MODEL.md",
    "docs/DEVIATIONS.md",
    "narrowgate/lattice.py",
    "narrowgate/merge.py",
    "narrowgate/parsers/must.py",
    "narrowgate/gate/admission.py",
    "narrowgate/gate/runtime.py",
    "narrowgate/attest/manifest.py",
    "tests/test_lattice_props.py",
    "tests/test_must_parser.py",
    "tests/test_merge.py",
    "tests/test_import_gate.py",
    "tests/test_toctou.py",
    "tests/test_small_model.py",
    "tests/test_guard.py",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_junit(path: Path) -> dict[str, int | float]:
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0, "time_s": 0.0}
    for suite in suites:
        totals["tests"] += int(suite.attrib.get("tests", 0))
        totals["failures"] += int(suite.attrib.get("failures", 0))
        totals["errors"] += int(suite.attrib.get("errors", 0))
        totals["skipped"] += int(suite.attrib.get("skipped", 0))
        totals["time_s"] += float(suite.attrib.get("time", 0.0))
    totals["passed"] = totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"]
    totals["time_s"] = round(totals["time_s"], 3)
    return totals


def main() -> int:
    out_dir = ROOT / "results" / "phase0"
    out_dir.mkdir(parents=True, exist_ok=True)
    stats_path = out_dir / "invariant_stats.json"

    with tempfile.TemporaryDirectory() as tmp:
        junit = Path(tmp) / "junit.xml"
        env = dict(os.environ)
        env["NARROWGATE_PHASE0_REPORT"] = str(stats_path)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", f"--junitxml={junit}"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        totals = parse_junit(junit) if junit.exists() else {"tests": 0}

    hypothesis_stats = json.loads(stats_path.read_text(encoding="utf-8")) if stats_path.exists() else {}
    payload = {
        "phase": "Phase 0",
        "date": "2026-12-26",
        "repository": "leeyonsei78/open_agent_code_config_narrowgate",
        "python": sys.version.split()[0],
        "pytest": totals,
        "hypothesis": hypothesis_stats,
        "preregistration_sha256": sha256_file(ROOT / "docs" / "PREREGISTRATION.md"),
        "files_sha256": {rel: sha256_file(ROOT / rel) for rel in KEY_FILES},
    }
    target = out_dir / "phase0_checks.json"
    target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"pytest": totals, "hypothesis": hypothesis_stats}, indent=2))
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
