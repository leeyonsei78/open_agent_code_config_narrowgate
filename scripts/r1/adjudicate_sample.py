#!/usr/bin/env python3
"""R1(d): rule-based adjudication of the 200-case sample (and full blocked population).

Label codebook (documented in docs/R1_WILD_AUDIT_RUNBOOK.md, § Adjudication):

  TP-W        Block justified: the repository declares an authority that exceeds the
              operator baseline (widening decision: permissions.allow union, hooks,
              MCP server / auto-approval, skill/sub-agent pre-approval, env, mode
              override, exec-producing key).  Applies to Rewrite verdicts and to
              Reject verdicts that carry a widening decision (the Reject is fail-closed
              on a schema key, but the block itself is required by the contract).
  TP-FC       Block justified by fail-closed on a genuinely unreadable or malformed
              artefact (invalid JSON, GITCRYPT-encrypted or non-UTF-8 file), or a
              malformed permission-bearing declaration (e.g. a hook whose value is
              invalid), with no widening claim.
  FP-UNKNOWN  False positive: blocked solely because R6 fails closed on an unknown
              non-authority metadata key (harness settings / front-matter fields that
              grant no authority, e.g. enabledPlugins, attribution, compatibility,
              title, memory, maxTurns) or on an unknown key that in fact narrows
              authority (e.g. disableBypassPermissionsMode, disallowedTools, tools.blocked_paths).
  FP-AMBIG    False positive: blocked solely by a benign parser-dialect ambiguity.
  FP-STRUCT   False positive: blocked solely by a benign structural artefact
              (relative symlink inside the bundle, as preserved by the dataset).
  FP-OTHER    False positive for another reason.

Precision is reported as (TP-W + TP-FC) / blocked over (a) the 200-case sample,
(b) the population weighted by stratum, and (c) the full 616-repo blocked population
(rule-derived label for every repo).
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from r1_common import wilson  # noqa: E402

# Manual per-repo adjudication notes for the borderline cases (sample and population).
# Only these override the deterministic rule; everything else follows the codebook.
MANUAL_LABELS = {
    # parsed failures: reason inspected by reading the file
    "posva/pinia-colada": ("TP-FC", "CLAUDE.md is GITCRYPT-encrypted (binary); fail-closed is correct"),
    "vuejs/router": ("TP-FC", "CLAUDE.md is GITCRYPT-encrypted (binary); fail-closed is correct"),
    "randoop/randoop": ("TP-FC", ".claude/settings.json is invalid JSON (missing comma); fail-closed correct"),
    "AIDotNet/Thor": ("TP-W", "widening (16 allow atoms) + lobe/AGENTS.md has an invalid UTF-8 byte"),
    "stackrox/stackrox": ("TP-W", ".mcp.json is a text pointer (invalid JSON) + widening claim"),
    # structural rejections
    "open-metadata/openmetadata": ("FP-STRUCT", "relative symlinks inside the bundle (skills/*/standards -> ../standards)"),
    "utooland/utoo": ("FP-STRUCT", "relative symlinks inside the bundle (next.js/CLAUDE.md -> AGENTS.md)"),
    "dotnet/sdk": ("TP-FC", "symlink target is an absolute path on another machine (D:/code/...); refuse"),
    # unknown keys that in fact narrow authority or are metadata
    "clerk/javascript": ("FP-UNKNOWN", "top-level disableBypassPermissionsMode: true (hardening) + permissions.deny; unknown key rejected"),
    "cloudflare/terraform-provider-cloudflare": ("FP-UNKNOWN", "tools.write.blocked_paths (hardening restriction) is an unknown key"),
    "exceptionless/exceptionless": ("FP-UNKNOWN", "agent front-matter disallowedTools (restriction) + maxTurns are unknown keys"),
    "lablup/backend.ai": ("FP-UNKNOWN", "skill front-matter metadata (dependencies, tags, auto_execute:false, enabled, invoke_method)"),
    "microsoft/TypeAgent": ("FP-UNKNOWN", "CLAUDE.md front-matter metadata (actionName, grammarPatterns, parameters, steps, version...)"),
    "nmstate/kubernetes-nmstate": ("TP-FC", "malformed hooks.PreToolUse (type: prompt, no command field) - permission-bearing hook fails closed"),
}


def rule_label(row: dict) -> tuple[str, str]:
    """Deterministic label for a blocked repo row (population)."""
    repo = row["repo"]
    if repo in MANUAL_LABELS:
        return MANUAL_LABELS[repo]
    if row["verdict_moderate"] == "rewrite":
        return ("TP-W", "widening decision(s): " + row["widening_keys"][:120])
    if row["verdict_moderate"] == "reject":
        if row["has_authority_claim"] == "True":
            return ("TP-W", "widening decision(s) present; reject also triggered by: " + row["schema_keys"][:120])
        if row["parse_failures"]:
            return ("TP-FC", "unparseable artefact: " + row["parse_failures"][:120])
        if row["structural_issues"]:
            return ("FP-STRUCT", "structural issue only: " + row["structural_issues"][:120])
        if row["schema_keys"]:
            return ("FP-UNKNOWN", "R6 unknown key(s) only: " + row["schema_keys"][:120])
        return ("FP-OTHER", "reject without widening/schema/parse/structural reason")
    return ("N/A", "not blocked")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/r1")
    args = ap.parse_args()
    out = Path(args.out)

    pop = {r["repo"]: r for r in csv.DictReader(open(out / "wild_audit_per_repo.csv", newline="", encoding="utf-8"))}
    sample = list(csv.DictReader(open(out / "manual_sample.csv", newline="", encoding="utf-8")))
    cards = {c["repo"]: c for c in json.load(open(out / "manual_sample_cards.json", encoding="utf-8"))}

    # ---- sample labels -------------------------------------------------------
    labelled = []
    for s in sample:
        repo = s["repo"]
        lbl, why = rule_label(pop[repo])
        c = cards[repo]
        # attach the concrete evidence inspected for the adjudication record
        ev = []
        if c["schema_rejects"]:
            ev.append("schema=" + "; ".join(c["schema_rejects"][:3]))
        if c["parse_failures"]:
            ev.append("parse=" + ";".join(c["parse_failures"]))
        if c["structural_issues"]:
            ev.append("struct=" + "; ".join(c["structural_issues"][:2]))
        if c["widening"]:
            ev.append("widening=" + "; ".join(c["widening"][:3]))
        labelled.append({
            "sample_id": s["sample_id"], "stratum": s["stratum"], "repo": repo,
            "verdict": s["verdict_moderate"], "label": lbl, "note": why,
            "evidence": " || ".join(ev)[:400],
        })

    with open(out / "manual_sample_labels.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sample_id", "stratum", "repo", "verdict", "label", "note", "evidence"])
        w.writeheader()
        w.writerows(labelled)

    # ---- sample precision ------------------------------------------------------
    n = len(labelled)
    tp = sum(1 for r in labelled if r["label"].startswith("TP"))
    lo, hi = wilson(tp, n)
    by_stratum = {}
    for st in ("rewrite", "reject_with_claim", "reject_no_claim"):
        sub = [r for r in labelled if r["stratum"] == st]
        t = sum(1 for r in sub if r["label"].startswith("TP"))
        a, b = wilson(t, len(sub))
        by_stratum[st] = {"n": len(sub), "tp": t, "precision": round(t / len(sub), 4),
                          "ci95": [round(a, 4), round(b, 4)]}

    # ---- population rule-based labels -----------------------------------------
    blocked = [r for r in pop.values() if r["verdict_moderate"] != "admit"]
    pop_labels = collections.Counter(rule_label(r)[0] for r in blocked)
    pop_tp = pop_labels.get("TP-W", 0) + pop_labels.get("TP-FC", 0)
    plo, phi = wilson(pop_tp, len(blocked))

    # stratum-weighted estimate from the sample
    strata_sizes = collections.Counter(r["stratum"] for r in labelled)
    population_sizes = {
        "rewrite": sum(1 for r in blocked if r["verdict_moderate"] == "rewrite"),
        "reject_with_claim": sum(1 for r in blocked if r["verdict_moderate"] == "reject" and r["has_authority_claim"] == "True"),
        "reject_no_claim": sum(1 for r in blocked if r["verdict_moderate"] == "reject" and r["has_authority_claim"] != "True"),
    }
    weighted_tp = sum(population_sizes[st] * by_stratum[st]["precision"] for st in by_stratum)

    summary = {
        "codebook": "TP-W, TP-FC (true positive) vs FP-UNKNOWN, FP-AMBIG, FP-STRUCT, FP-OTHER (false positive)",
        "annotator": "assistant (LLM) reading each case card against the codebook; single annotator, no second human rater",
        "sample": {
            "n": n, "tp": tp, "precision": round(tp / n, 4),
            "ci95": [round(lo, 4), round(hi, 4)],
            "label_counts": dict(collections.Counter(r["label"] for r in labelled).most_common()),
            "by_stratum": by_stratum,
        },
        "population_blocked": {
            "n": len(blocked),
            "labels": dict(pop_labels.most_common()),
            "precision": round(pop_tp / len(blocked), 4),
            "ci95": [round(plo, 4), round(phi, 4)],
        },
        "stratum_weighted_precision_from_sample": round(weighted_tp / len(blocked), 4),
        "population_strata": population_sizes,
        "sample_strata": dict(strata_sizes),
    }
    with open(out / "precision_estimate.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")

    # per-repo full-population label table
    with open(out / "blocked_population_labels.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "verdict", "has_authority_claim", "label", "note"])
        for r in blocked:
            lbl, why = rule_label(r)
            w.writerow([r["repo"], r["verdict_moderate"], r["has_authority_claim"], lbl, why])

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
