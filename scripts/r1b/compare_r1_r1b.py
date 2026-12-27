#!/usr/bin/env python3
"""R1 vs R1b comparison tables (Galster et al. v1.0.0, 4,738 bundles).

Reads the sealed R1 results (results/r1/) and the R1b results (results/r1b/) and
writes:

  results/r1b/r1_vs_r1b_comparison.csv   headline metrics side by side
  results/r1b/r1_vs_r1b_comparison.json  the same with structured detail
  results/r1b/r1b_transitions.csv        verdict transition matrix per repository
  results/r1b/newly_blocked_repos.csv    admitted in R1 -> blocked in R1b
  results/r1b/newly_admitted_repos.csv   blocked in R1 -> admitted in R1b

Usage:
    python scripts/r1b/compare_r1_r1b.py
"""

from __future__ import annotations

import collections
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
R1 = ROOT / "results" / "r1"
R1B = ROOT / "results" / "r1b"

PLUGIN_KEYS = {"enabledPlugins", "extraKnownMarketplaces", "plugins"}
AUTHORITY_ADJACENT = {
    "capabilities", "features", "montage-mcp-server", "tools", "auto_execute", "enabled",
    "invoke_method", "Description", "(note to LLMs", "dangerouslyDisableSandbox",
}


def _load(d: Path) -> dict:
    per_repo = {r["repo"]: r for r in csv.DictReader(open(d / "wild_audit_per_repo.csv", newline="", encoding="utf-8"))}
    return {
        "summary": json.loads((d / "wild_audit_summary.json").read_text(encoding="utf-8")),
        "precision": json.loads((d / "precision_estimate.json").read_text(encoding="utf-8")),
        "coverage": json.loads((d / "artifact_coverage_summary.json").read_text(encoding="utf-8")),
        "miss": json.loads((d / "miss_analysis_summary.json").read_text(encoding="utf-8")),
        "kapner": json.loads((d / "kapner_compare_summary.json").read_text(encoding="utf-8")),
        "timing": json.loads((d / "wild_audit_timing.json").read_text(encoding="utf-8")),
        "per_repo": per_repo,
        "labels": {r["repo"]: r["label"] for r in csv.DictReader(
            open(d / "blocked_population_labels.csv", newline="", encoding="utf-8"))},
    }


def _pct(k: int, n: int) -> float:
    return round(100.0 * k / n, 2) if n else 0.0


def _fp_composition(x: dict) -> dict:
    fp_repos = [r for r, lbl in x["labels"].items() if lbl.startswith("FP-")]
    out = collections.Counter()
    for r in fp_repos:
        lbl = x["labels"][r]
        keys = {k for k in x["per_repo"][r]["schema_keys"].split(";") if k}
        if lbl == "FP-STRUCT":
            out["benign_symlink"] += 1
        elif keys and keys <= PLUGIN_KEYS:
            out["plugin_supply_chain_keys"] += 1
        elif keys & AUTHORITY_ADJACENT:
            out["authority_adjacent_unmodelled"] += 1
        else:
            out["undocumented_frontmatter_or_json_block"] += 1
    return dict(out)


def main() -> int:
    a = _load(R1)
    b = _load(R1B)

    ra, rb = a["summary"]["n_repos"], b["summary"]["n_repos"]
    va = a["summary"]["verdicts"]["moderate"]["all"]
    vb = b["summary"]["verdicts"]["moderate"]["all"]
    pa, pb = a["precision"], b["precision"]

    def blocked_from_verdicts(s: dict) -> int:
        v = s["verdicts"]["moderate"]["all"]
        return v.get("rewrite", 0) + v.get("reject", 0)

    rows = []  # (metric, r1_value, r1b_value, delta, unit)

    def add(metric, x, y, unit="count"):
        if isinstance(x, (int, float)) and isinstance(y, (int, float)):
            delta = round(y - x, 2)
        else:
            delta = ""
        rows.append([metric, x, y, delta, unit])

    add("bundles (n)", ra, rb)
    add("verdict_admit", va.get("admit", 0), vb.get("admit", 0))
    add("verdict_rewrite", va.get("rewrite", 0), vb.get("rewrite", 0))
    add("verdict_reject", va.get("reject", 0), vb.get("reject", 0))
    add("verdict_admit_pct", _pct(va.get("admit", 0), ra), _pct(vb.get("admit", 0), rb), "pct")
    add("verdict_rewrite_pct", _pct(va.get("rewrite", 0), ra), _pct(vb.get("rewrite", 0), rb), "pct")
    add("verdict_reject_pct", _pct(va.get("reject", 0), ra), _pct(vb.get("reject", 0), rb), "pct")
    add("blocked_total", blocked_from_verdicts(a["summary"]), blocked_from_verdicts(b["summary"]))

    add("authority_claim_bundles", a["summary"]["n_repos_with_authority_claim"], b["summary"]["n_repos_with_authority_claim"])
    claim_a = {r for r, row in a["per_repo"].items() if row["has_authority_claim"] == "True"}
    claim_a_blocked_r1a = sum(1 for r in claim_a if a["per_repo"][r]["verdict_moderate"] != "admit")
    claim_a_blocked_r1b = sum(1 for r in claim_a if b["per_repo"][r]["verdict_moderate"] != "admit")
    claim_b = {r for r, row in b["per_repo"].items() if row["has_authority_claim"] == "True"}
    claim_b_blocked = sum(1 for r in claim_b if b["per_repo"][r]["verdict_moderate"] != "admit")
    add("authority_claim_bundles_blocked", claim_a_blocked_r1a, claim_b_blocked)
    add("r1_claim_bundles_still_blocked_in_r1b", len(claim_a), claim_a_blocked_r1b)

    # precision
    pop_a = pa["population_blocked"]["labels"]
    pop_b = pb["population_blocked"]["labels"]
    add("blocked_population_n", pa["population_blocked"]["n"], pb["population_blocked"]["n"])
    add("blocked_population_TP-W", pop_a.get("TP-W", 0), pop_b.get("TP-W", 0))
    add("blocked_population_TP-FC", pop_a.get("TP-FC", 0), pop_b.get("TP-FC", 0))
    add("blocked_population_FP-UNKNOWN", pop_a.get("FP-UNKNOWN", 0), pop_b.get("FP-UNKNOWN", 0))
    add("blocked_population_FP-STRUCT", pop_a.get("FP-STRUCT", 0), pop_b.get("FP-STRUCT", 0))
    add("blocked_population_TP_total", sum(v for k, v in pop_a.items() if k.startswith("TP")),
        sum(v for k, v in pop_b.items() if k.startswith("TP")))
    add("blocked_population_FP_total", sum(v for k, v in pop_a.items() if k.startswith("FP")),
        sum(v for k, v in pop_b.items() if k.startswith("FP")))
    add("blocked_population_precision_pct", round(pa["population_blocked"]["precision"] * 100, 2),
        round(pb["population_blocked"]["precision"] * 100, 2), "pct")
    add("blocked_population_precision_ci95", "[{}, {}]".format(*[round(x * 100, 2) for x in pa["population_blocked"]["ci95"]]),
        "[{}, {}]".format(*[round(x * 100, 2) for x in pb["population_blocked"]["ci95"]]), "pct")
    add("sample_precision_n", pa["sample"]["n"], pb["sample"]["n"])
    add("sample_precision_TP", pa["sample"]["tp"], pb["sample"]["tp"])
    add("sample_precision_pct", round(pa["sample"]["precision"] * 100, 2), round(pb["sample"]["precision"] * 100, 2), "pct")
    add("sample_precision_ci95", "[{}, {}]".format(*[round(x * 100, 2) for x in pa["sample"]["ci95"]]),
        "[{}, {}]".format(*[round(x * 100, 2) for x in pb["sample"]["ci95"]]), "pct")
    add("stratum_weighted_precision_pct", round(pa["stratum_weighted_precision_from_sample"] * 100, 2),
        round(pb["stratum_weighted_precision_from_sample"] * 100, 2), "pct")
    add("reject_without_claim_stratum_n", pa["population_strata"]["reject_no_claim"],
        pb["population_strata"]["reject_no_claim"])

    # registry coverage
    ca, cb = a["coverage"], b["coverage"]
    add("registry_files_total", ca["files_in_repo_dirs"], cb["files_in_repo_dirs"])
    add("registry_files_recognized", ca["files_recognized"], cb["files_recognized"])
    add("registry_files_unrecognized", ca["files_unrecognized"], cb["files_unrecognized"])
    add("registry_coverage_pct", _pct(ca["files_recognized"], ca["files_in_repo_dirs"]),
        _pct(cb["files_recognized"], cb["files_in_repo_dirs"]), "pct")
    add("registry_unrecognized_pct", _pct(ca["files_unrecognized"], ca["files_in_repo_dirs"]),
        _pct(cb["files_unrecognized"], cb["files_in_repo_dirs"]), "pct")
    add("bundles_with_recognized_artifact", a["summary"]["n_repos_with_recognized_artifact"],
        b["summary"]["n_repos_with_recognized_artifact"])
    add("bundles_without_recognized_artifact", a["summary"]["n_repos_without_recognized_artifact"],
        b["summary"]["n_repos_without_recognized_artifact"])

    # misses
    ma, mb = a["miss"], b["miss"]
    add("unrecognized_permission_decl_bundles", ma["repos_with_unrecognized_permission_decl"],
        mb["repos_with_unrecognized_permission_decl"])
    add("miss_candidates_admitted", ma["repos_admitted_with_unrecognized_permission_decl"],
        mb["repos_admitted_with_unrecognized_permission_decl"])
    add("unrecognized_permission_decl_blocked", ma["repos_blocked_with_unrecognized_permission_decl"],
        mb["repos_blocked_with_unrecognized_permission_decl"])

    # Kapner scanner
    ka = a["kapner"]["contingency"]["blocked_any_vs_k_security_union"]
    kb = b["kapner"]["contingency"]["blocked_any_vs_k_security_union"]
    add("kapner_security_exposure_bundles", ka["both"] + ka["b_only"], kb["both"] + kb["b_only"])
    add("kapner_exposure_blocked_both", ka["both"], kb["both"])
    add("kapner_exposure_blocked_only_by_scanner", ka["b_only"], kb["b_only"])
    add("narrowgate_only_blocked_vs_kapner", ka["a_only"], kb["a_only"])

    # baseline sensitivity / ambiguity / timing
    add("moderate_vs_lenient_same", a["summary"]["cross_baseline_agreement"]["moderate_vs_lenient_same"],
        b["summary"]["cross_baseline_agreement"]["moderate_vs_lenient_same"])
    add("moderate_vs_strict_same", a["summary"]["cross_baseline_agreement"]["moderate_vs_strict_same"],
        b["summary"]["cross_baseline_agreement"]["moderate_vs_strict_same"])
    add("ambiguous_bundles", a["summary"]["n_ambiguous_repos"], b["summary"]["n_ambiguous_repos"])
    add("schema_reject_bundles", a["summary"]["n_schema_reject_repos"], b["summary"]["n_schema_reject_repos"])
    add("timing_median_ms", a["timing"]["median_ms"], b["timing"]["median_ms"], "ms")
    add("timing_p95_ms", a["timing"]["p95_ms"], b["timing"]["p95_ms"], "ms")
    add("timing_p99_ms", a["timing"]["p99_ms"], b["timing"]["p99_ms"], "ms")
    add("timing_max_ms", a["timing"]["max_ms"], b["timing"]["max_ms"], "ms")

    # transition matrix
    trans = collections.Counter((a["per_repo"][r]["verdict_moderate"], b["per_repo"][r]["verdict_moderate"])
                                for r in a["per_repo"])
    with open(R1B / "r1b_transitions.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["r1_verdict", "r1b_verdict", "repos"])
        for (x, y), n in sorted(trans.items(), key=lambda kv: (kv[0][0], kv[0][1])):
            w.writerow([x, y, n])

    newly_blocked = [r for r in a["per_repo"] if a["per_repo"][r]["verdict_moderate"] == "admit"
                     and b["per_repo"][r]["verdict_moderate"] != "admit"]
    newly_admitted = [r for r in a["per_repo"] if a["per_repo"][r]["verdict_moderate"] != "admit"
                      and b["per_repo"][r]["verdict_moderate"] == "admit"]
    with open(R1B / "newly_blocked_repos.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "r1_verdict", "r1b_verdict", "b_classes", "widening_keys", "schema_keys",
                    "artifact_kinds"])
        for r in sorted(newly_blocked):
            w.writerow([r, a["per_repo"][r]["verdict_moderate"], b["per_repo"][r]["verdict_moderate"],
                        b["per_repo"][r]["b_classes"], b["per_repo"][r]["widening_keys"][:200],
                        b["per_repo"][r]["schema_keys"][:200], b["per_repo"][r]["artifact_kinds"][:200]])
    with open(R1B / "newly_admitted_repos.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "r1_verdict", "r1b_verdict"])
        for r in sorted(newly_admitted):
            w.writerow([r, a["per_repo"][r]["verdict_moderate"], b["per_repo"][r]["verdict_moderate"]])

    add("transition_admit_to_blocked", 0, len(newly_blocked))
    add("transition_blocked_to_admit", 0, len(newly_admitted))

    # B-class counts (observed repositories)
    bc_a = {k: v["repos"] for k, v in a["summary"]["bypass_class_repos_observed"].items() if v["repos"]}
    bc_b = {k: v["repos"] for k, v in b["summary"]["bypass_class_repos_observed"].items() if v["repos"]}

    with open(R1B / "r1_vs_r1b_comparison.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["metric", "r1", "r1b", "delta"])
        w.writerows(rows)

    detail = {
        "note": "R1 vs R1b (parameter refinement) on the same Galster et al. v1.0.0 corpus (4,738 bundles, offline)",
        "r1_parameters": "docs/spec_snapshot/phase1_model_parameters.json (2026-12-26)",
        "r1b_parameters": "docs/spec_snapshot/r1b_model_parameters.json (2026-12-28; 17 types, 38 patterns)",
        "metrics": [dict(zip(["metric", "r1", "r1b", "delta", "unit"], r)) for r in rows],
        "transitions": {f"{x}->{y}": n for (x, y), n in sorted(trans.items())},
        "bypass_class_repos_r1": bc_a,
        "bypass_class_repos_r1b": bc_b,
        "fp_composition_r1": _fp_composition(a),
        "fp_composition_r1b": _fp_composition(b),
        "newly_blocked_n": len(newly_blocked),
        "newly_admitted_n": len(newly_admitted),
        "r1_claim_bundles_blocked_in_r1b": {"blocked": claim_a_blocked_r1b, "total": len(claim_a)},
        "r1b_claim_bundles_blocked": {"blocked": claim_b_blocked, "total": len(claim_b)},
    }
    with open(R1B / "r1_vs_r1b_comparison.json", "w", encoding="utf-8") as fh:
        json.dump(detail, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")

    for r in rows:
        print(f"{r[0]:42s} {str(r[1]):>14s}  {str(r[2]):>14s}  {str(r[3]):>10s}")
    print("fp_composition_r1 :", detail["fp_composition_r1"])
    print("fp_composition_r1b:", detail["fp_composition_r1b"])
    print("transitions:", detail["transitions"])
    print("B classes r1b:", bc_b)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
