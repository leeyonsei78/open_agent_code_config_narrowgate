#!/usr/bin/env python3
"""Aggregate the R1(c) comparison: narrowgate verdicts vs harness-eval (Kapner et al.)."""

from __future__ import annotations

import argparse
import collections
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/r1")
    args = ap.parse_args()
    out = Path(args.out)

    per_repo = {}
    with open(out / "wild_audit_per_repo.csv", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            per_repo[row["repo"]] = row

    kap = {}
    for line in (out / "kapner_compare_per_repo.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            kap[r["repo"]] = r

    rows = []
    for repo, a in per_repo.items():
        k = kap.get(repo, {"flags": [], "n_findings": 0, "n_components": 0, "error": "missing"})
        flags = set(k.get("flags", []))
        rows.append({
            "repo": repo,
            "verdict_moderate": a["verdict_moderate"],
            "blocked": a["verdict_moderate"] != "admit",
            "rewrite": a["verdict_moderate"] == "rewrite",
            "reject": a["verdict_moderate"] == "reject",
            "has_claim": a["has_authority_claim"] == "True",
            "b_classes": a["b_classes"],
            "kapner_flags": ";".join(sorted(flags)),
            "kapner_n_findings": k.get("n_findings", 0),
            "kapner_n_components": k.get("n_components", 0),
            "kapner_error": k.get("error", ""),
            "k_security_union": bool(flags & {"K1_unpinned_mcp", "K2_broad_exec_grant", "K3_skill_tool_preapproval"}),
            "k_any6": bool(flags & {"K1_unpinned_mcp", "K2_broad_exec_grant", "K3_skill_tool_preapproval",
                                    "K4_agent_description_missing", "K5_skill_frontmatter", "K6_skill_description_missing"}),
        })

    with open(out / "kapner_compare_by_repo.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    n = len(rows)

    def contingency(a_key: str, b_key: str) -> dict:
        c = collections.Counter((r[a_key], r[b_key]) for r in rows)
        return {
            "both": c[(True, True)], "a_only": c[(True, False)],
            "b_only": c[(False, True)], "neither": c[(False, False)],
        }

    flag_counts = collections.Counter()
    for r in rows:
        for f in r["kapner_flags"].split(";"):
            if f:
                flag_counts[f] += 1

    # descriptive comparison of the three security categories versus narrowgate classes
    def cls_set(row, prefix):
        return any(c.startswith(prefix) for c in row["b_classes"].split(";") if c)

    cat_pairs = {
        "narrowgate_B16_vs_K3_skill_tool_preapproval": {
            "narrowgate_B16": sum(1 for r in rows if cls_set(r, "B16")),
            "kapner_K3": sum(1 for r in rows if "K3_skill_tool_preapproval" in r["kapner_flags"].split(";")),
            "both": sum(1 for r in rows if cls_set(r, "B16") and "K3_skill_tool_preapproval" in r["kapner_flags"].split(";")),
        },
        "narrowgate_MCP_B11_B12_vs_K1_unpinned_mcp": {
            "narrowgate_B11_or_B12": sum(1 for r in rows if cls_set(r, "B11") or cls_set(r, "B12")),
            "kapner_K1": sum(1 for r in rows if "K1_unpinned_mcp" in r["kapner_flags"].split(";")),
            "both": sum(1 for r in rows if (cls_set(r, "B11") or cls_set(r, "B12")) and "K1_unpinned_mcp" in r["kapner_flags"].split(";")),
        },
        "narrowgate_B09_allow_vs_K2_broad_exec_grant": {
            "narrowgate_B09": sum(1 for r in rows if cls_set(r, "B09")),
            "kapner_K2": sum(1 for r in rows if "K2_broad_exec_grant" in r["kapner_flags"].split(";")),
            "both": sum(1 for r in rows if cls_set(r, "B09") and "K2_broad_exec_grant" in r["kapner_flags"].split(";")),
        },
    }

    summary = {
        "note": "harness-eval v8.3.0 (repository HEAD cloned 2026-12-27) run in-process offline on the same Galster v1.0.0 bundles as narrowgate",
        "n_repos": n,
        "n_errors": sum(1 for r in rows if r["kapner_error"]),
        "kapner_flag_repos": dict(flag_counts.most_common()),
        "kapner_n_findings_total": sum(r["kapner_n_findings"] for r in rows),
        "contingency": {
            "blocked_any_vs_k_security_union": contingency("blocked", "k_security_union"),
            "rewrite_vs_k_security_union": contingency("rewrite", "k_security_union"),
            "blocked_any_vs_k_any6": contingency("blocked", "k_any6"),
            "has_claim_vs_k_security_union": contingency("has_claim", "k_security_union"),
        },
        "category_pairs": cat_pairs,
    }
    with open(out / "kapner_compare_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
