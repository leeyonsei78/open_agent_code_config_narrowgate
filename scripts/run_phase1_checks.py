#!/usr/bin/env python3
"""Run the Phase 1 checks, write results/phase1/phase1_checks.json and update repro_manifest.json.

Steps
1. run the full pytest suite (Phase 0 + Phase 1 tests) with JUnit XML; the Phase 0 10,000-draw
   property test writes results/phase0/invariant_stats.json again (same deterministic draws);
2. verify sha256(docs/PREREGISTRATION.md) equals the frozen hash recorded in
   docs/PREREGISTRATION.sha256 (the preregistration must be unchanged);
3. read the Phase 1 results (hypotheses.json, invariant_stats.json, small_model.json,
   oracle_agreement.json, closure_summary.json, latency.csv, figures);
4. write results/phase1/phase1_checks.json;
5. rewrite repro_manifest.json as the Phase 1 seal: SHA-256 of every result file, code file,
   unchanged preregistration hash, hypothesis verdicts, commit record.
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
FROZEN_PREREG_SHA = "e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799"
REPO_URL = "https://github.com/leeyonsei78/open_agent_code_config_narrowgate"

KEY_FILES = (
    "docs/PREREGISTRATION.md",
    "docs/PREREGISTRATION.sha256",
    "docs/FORMAL_MODEL.md",
    "docs/THREAT_MODEL.md",
    "docs/DEVIATIONS.md",
    "docs/RESULTS.md",
    "docs/spec_snapshot/phase1_model_parameters.json",
    "narrowgate/__init__.py",
    "narrowgate/params.py",
    "narrowgate/lattice.py",
    "narrowgate/closure.py",
    "narrowgate/merge.py",
    "narrowgate/policy.py",
    "narrowgate/artifacts.py",
    "narrowgate/cli.py",
    "narrowgate/parsers/must.py",
    "narrowgate/parsers/dialects.py",
    "narrowgate/parsers/json5.py",
    "narrowgate/parsers/yaml_lite.py",
    "narrowgate/parsers/gitconfig.py",
    "narrowgate/gate/admission.py",
    "narrowgate/gate/runtime.py",
    "narrowgate/gate/rules.py",
    "narrowgate/attest/manifest.py",
    "narrowgate/attest/verify.py",
    "bench/generator.py",
    "bench/oracle_spec.py",
    "bench/oracle_sandbox.py",
    "bench/baselines/__init__.py",
    "bench/baselines/ablations.py",
    "bench/mutators/__init__.py",
    "bench/runner.py",
    "scripts/run_h5.py",
    "scripts/run_phase1_checks.py",
)

RESULT_FILES = (
    "results/summary.csv",
    "results/per_class.csv",
    "results/ablation.csv",
    "results/latency.csv",
    "results/closure.csv",
    "results/closure_summary.json",
    "results/oracle_agreement.json",
    "results/hypotheses.json",
    "results/per_repo.csv.gz",
    "results/phase1/invariant_stats.json",
    "results/phase1/small_model.json",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_junit(path: Path) -> dict:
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


def git_head() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:  # pragma: no cover
        return ""


def main() -> int:
    out_dir = ROOT / "results" / "phase1"
    out_dir.mkdir(parents=True, exist_ok=True)

    junit_tmp = Path(tempfile.mkdtemp()) / "junit.xml"
    env = dict(os.environ)
    env["NARROWGATE_PHASE0_REPORT"] = str(ROOT / "results" / "phase0" / "invariant_stats.json")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", f"--junitxml={junit_tmp}"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    sys.stdout.write(proc.stdout[-3000:])
    sys.stderr.write(proc.stderr[-2000:])
    totals = parse_junit(junit_tmp) if junit_tmp.exists() else {"tests": 0}

    prereg_sha = sha256_file(ROOT / "docs" / "PREREGISTRATION.md")
    prereg_unchanged = prereg_sha == FROZEN_PREREG_SHA

    hypotheses = json.loads((ROOT / "results" / "hypotheses.json").read_text(encoding="utf-8"))
    oracle = json.loads((ROOT / "results" / "oracle_agreement.json").read_text(encoding="utf-8"))
    closure = json.loads((ROOT / "results" / "closure_summary.json").read_text(encoding="utf-8"))
    inv = json.loads((out_dir / "invariant_stats.json").read_text(encoding="utf-8"))
    sm = json.loads((out_dir / "small_model.json").read_text(encoding="utf-8"))
    figures = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "results" / "figures").glob("*"))

    phase1_checks = {
        "phase": "Phase 1",
        "date": "2026-12-27",
        "repository": "leeyonsei78/open_agent_code_config_narrowgate",
        "python": sys.version.split()[0],
        "pytest": totals,
        "preregistration": {
            "path": "docs/PREREGISTRATION.md",
            "sha256": prereg_sha,
            "frozen_sha256": FROZEN_PREREG_SHA,
            "unchanged": prereg_unchanged,
        },
        "hypothesis_verdicts": {k: hypotheses[k]["supported"] for k in ("H1", "H2", "H3", "H4", "H5")},
        "hypotheses": hypotheses,
        "oracle_agreement": oracle,
        "closure": closure["overall"],
        "invariant": inv,
        "small_model": sm,
        "figures": figures,
        "result_files_sha256": {rel: sha256_file(ROOT / rel) for rel in RESULT_FILES if (ROOT / rel).is_file()},
    }
    checks_path = out_dir / "phase1_checks.json"
    checks_path.write_text(json.dumps(phase1_checks, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    manifest_path = ROOT / "repro_manifest.json"
    old = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest = {
        "schema": "repro_manifest/v0.2",
        "repository": "leeyonsei78/open_agent_code_config_narrowgate",
        "repository_url": REPO_URL,
        "package": "narrowgate",
        "phase": "Phase 1 (gate complete + Track 1 synthetic benchmark)",
        "version": "0.2.0",
        "date": "2026-12-27",
        "author": old["author"],
        "licenses": old["licenses"],
        "target_journal": old["target_journal"],
        "preregistration": old["preregistration"],
        "experiments": {
            "main_experiments_run": True,
            "status": "Phase 1 Track 1 benchmark run: 32 evaluation seeds (2000–2031) × 300 repositories + 40 composition chains; mutation closure depth 2 over 14 operators (4,220 mutants per class seed); no dev seed (1900–1907) reported",
            "seeds": list(range(2000, 2032)),
            "dev_seeds_reserved_not_reported": list(range(1900, 1908)),
            "track2_github_crawling": "excluded from the main contribution; no crawling code",
            "hypothesis_verdicts": phase1_checks["hypothesis_verdicts"],
            "oracle_agreement_rate": oracle["agreement_rate"],
            "closure": closure["overall"],
            "invariant": {"draws": inv["draws"], "holds": inv["holds"], "rate": inv["rate"], "chunks": inv["chunks"]},
            "small_model": {k: sm[k] for k in ("authorities", "layers", "checked", "holds", "rate", "unguarded_widening")},
            "results": [{"path": rel, "sha256": sha256_file(ROOT / rel)} for rel in RESULT_FILES if (ROOT / rel).is_file()],
            "figures": [{"path": rel, "sha256": sha256_file(ROOT / rel)} for rel in figures],
            "manifests": "results/manifests/manifest_seed{2000..2031}.json",
            "phase1_checks": {"path": "results/phase1/phase1_checks.json", "sha256": sha256_file(checks_path)},
        },
        "phase0_checks": old.get("phase0_checks", {}),
        "files_sha256": {rel: sha256_file(ROOT / rel) for rel in KEY_FILES if (ROOT / rel).is_file()},
        "provenance": {
            "phase0_freeze_commit": old["preregistration"]["commit"],
            "phase1_base_commit": git_head(),
            "phase1_commit": "",
            "note": "phase1_commit is recorded by the follow-up commit that adds it",
        },
        "environment": {
            "hypothesis": "chunked: 10 chunks × 10,000 i.i.d. draws, database=None, derandomize=False (scripts/run_h5.py)",
            "gpu": False,
            "llm": False,
            "network": False,
        },
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"pytest": totals, "prereg_unchanged": prereg_unchanged, "verdicts": phase1_checks["hypothesis_verdicts"]}, ensure_ascii=False))
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
