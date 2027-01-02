#!/usr/bin/env python3
"""Run the frozen R1b audit on the locally sealed P1d public holdout."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "exp" / "r1d_oos_20270102" / "out"
HOLDOUT = Path(r"C:\work\e4p1_eval\p1d_holdout_repos")
GALSTER_REPOS = ROOT / "data" / "galster" / "extracted" / "repos"
P1D_ROOT = Path(r"C:\work\qmigrate_poc\exp\public_eval_20261231\p1d_holdout")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    if not HOLDOUT.is_dir():
        raise SystemExit(f"missing holdout directory: {HOLDOUT}")
    if not GALSTER_REPOS.is_dir():
        raise SystemExit(f"missing Galster repository directory: {GALSTER_REPOS}")
    OUT.mkdir(parents=True, exist_ok=True)

    holdout_dirs = sorted(p.name for p in HOLDOUT.iterdir() if p.is_dir())
    galster_dirs = sorted(p.name for p in GALSTER_REPOS.iterdir() if p.is_dir())
    galster_normalized = {name.replace("§", "__") for name in galster_dirs}
    overlap = sorted(set(holdout_dirs) & galster_normalized)

    command = [
        sys.executable,
        str(ROOT / "scripts" / "r1b" / "run_r1b_audit.py"),
        "--repos",
        str(HOLDOUT),
        "--out",
        str(OUT),
        "--seed",
        "20270102",
        "--max-seconds",
        "600",
    ]
    started = time.perf_counter()
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    elapsed = time.perf_counter() - started
    (OUT / "runner_stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (OUT / "runner_stderr.txt").write_text(completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise SystemExit(f"R1b audit failed with exit code {completed.returncode}")

    summary = load_json(OUT / "wild_audit_summary.json")
    timing = load_json(OUT / "wild_audit_timing.json")
    with (OUT / "wild_audit_per_repo.csv").open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    verdicts = Counter(row["verdict_moderate"] for row in rows)
    flagged = [row for row in rows if row["verdict_moderate"] != "admit"]
    p1d_manifest = P1D_ROOT / "manifest.json"
    p1d_protocol = P1D_ROOT / "holdout_protocol.md"
    parameters = ROOT / "docs" / "spec_snapshot" / "r1b_model_parameters.json"
    galster_csv = ROOT / "data" / "galster" / "extracted" / "repos.csv"

    overlap_interpretation = (
        "strict corpus-disjoint relative to the local Galster directory snapshot; no directory-name overlap observed"
        if not overlap
        else "parameter-OOS relative to R1b; not strictly corpus-disjoint because the listed overlap is recorded"
    )
    split_manifest = {
        "evaluation": "R1d frozen R1b parameter evaluation on the P1d public holdout",
        "selection": {
            "source": str(P1D_ROOT),
            "input_root": str(HOLDOUT),
            "criteria": "all locally available P1d holdout directories, no rule or parameter tuning",
            "repository_count": len(holdout_dirs),
            "repositories": holdout_dirs,
            "galster_directory_count": len(galster_dirs),
            "galster_name_overlap_count": len(overlap),
            "galster_name_overlap": overlap,
            "interpretation": overlap_interpretation,
        },
        "source_sha256": {
            "p1d_manifest.json": sha256(p1d_manifest),
            "p1d_holdout_protocol.md": sha256(p1d_protocol),
            "r1b_model_parameters.json": sha256(parameters),
            "galster_repos.csv": sha256(galster_csv),
        },
    }
    (OUT / "split_manifest.json").write_text(
        json.dumps(split_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    symlink_rows = [
        {"repo": row["repo"], "n_symlinks": int(row["n_symlinks"])}
        for row in rows
        if int(row["n_symlinks"]) > 0
    ]
    result = {
        "evaluation": "R1d frozen R1b parameter evaluation",
        "seed": 20270102,
        "parameters": summary["parameters"],
        "dataset": split_manifest["selection"],
        "admit_rate": summary["verdict_moderate_shares"]["all"]["admit"],
        "verdict_counts": dict(verdicts),
        "flagged_count": len(flagged),
        "flagged_by_verdict": {
            "reject": verdicts.get("reject", 0),
            "rewrite": verdicts.get("rewrite", 0),
        },
        "wilson_95_ci_pct": summary["verdict_moderate_shares"]["all"]["admit"]["ci95"],
        "fp_candidates": {
            "status": "not_adjudicated",
            "count": len(flagged),
            "definition": "all non-admit rows are an adjudication queue; no false-positive labels are inferred",
            "repos": [
                {
                    "repo": row["repo"],
                    "verdict": row["verdict_moderate"],
                    "primary_reason": row["primary_reason"],
                    "reason_codes": row["reason_codes"],
                }
                for row in flagged
            ],
        },
        "runtime": {
            "wall_seconds": None,
            "wall_measurement": "not captured as one process; the shell limit required resumable audit chunks",
            "per_repo_timing": timing,
            "timing_source": "wild_audit_timing.json",
        },
        "windows_symlink_observation": {
            "total_symlinks": summary["n_symlinks"],
            "repos_with_symlinks": symlink_rows,
            "note": "The audit enumerated the Windows checkout as provided; no symlink normalization or translation was applied.",
        },
        "command": command,
    }
    (OUT / "r1d_oos_results.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    report = (
        "# R1d Frozen R1b OOS Evaluation\n\n"
        f"- Repositories: {len(rows)}\n"
        f"- Moderate admit: {result['admit_rate']['k']}/{result['admit_rate']['n']} ({result['admit_rate']['pct']}%)\n"
        f"- Wilson 95% CI: {result['wilson_95_ci_pct'][0]}–{result['wilson_95_ci_pct'][1]}%\n"
        f"- Flagged: {result['flagged_count']} (reject {result['flagged_by_verdict']['reject']}, rewrite {result['flagged_by_verdict']['rewrite']})\n"
        "- False-positive status: not adjudicated; flagged rows are listed as candidates only.\n"
        f"- Galster name overlap: {len(overlap)}; see `split_manifest.json`.\n"
        f"- Windows symlinks observed: {summary['n_symlinks']}.\n"
    )
    (OUT / "report.md").write_text(report, encoding="utf-8")

    repro = {
        "branch": "exp/r1d-oos-laptop-20270102",
        "output": str(OUT.relative_to(ROOT)).replace("\\", "/"),
        "command": command,
        "parameter_snapshot": str(parameters.relative_to(ROOT)).replace("\\", "/"),
        "parameter_sha256": sha256(parameters),
        "p1d_manifest_sha256": sha256(p1d_manifest),
        "raw_outputs": sorted(p.name for p in OUT.iterdir() if p.is_file()),
    }
    (OUT / "repro_manifest_r1d_oos.json").write_text(
        json.dumps(repro, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    checksum_name = "SHA256SUMS_r1d_oos.txt"
    verification_name = "checksum_verification.json"
    checksum_files = sorted(
        p for p in OUT.iterdir()
        if p.is_file() and p.name not in {checksum_name, verification_name}
    )
    checksum_lines = [
        f"{sha256(path)}  {path.relative_to(OUT).as_posix()}"
        for path in checksum_files
    ]
    (OUT / checksum_name).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    checks = []
    for line in checksum_lines:
        expected, relative = line.split("  ", 1)
        actual = sha256(OUT / relative)
        checks.append({"file": relative, "expected": expected, "actual": actual, "ok": expected == actual})
    (OUT / verification_name).write_text(
        json.dumps(
            {
                "manifest": checksum_name,
                "excluded_from_manifest": [verification_name, checksum_name],
                "files_checked": len(checks),
                "all_ok": all(item["ok"] for item in checks),
                "checks": checks,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
