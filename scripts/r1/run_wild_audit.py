#!/usr/bin/env python3
"""R1 wild audit: run the narrowgate admission gate over the Galster et al.
v1.0.0 snapshot (4,738 repositories, 18,167 collected configuration files).

Usage (from the repository root):

    python scripts/r1/run_wild_audit.py \
        --repos /path/to/galster/extracted/repos \
        --out results/r1 \
        --seed 20261227

The dataset itself is never copied into the repository; only derived,
deterministic tables are written to ``results/r1``.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import sys
import time
from pathlib import Path

# make the package importable when run as a script from the repository root
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from narrowgate.artifacts import enumerate_bundle  # noqa: E402
from narrowgate.gate.admission import admit_bundle_full  # noqa: E402
from narrowgate.lattice import Authority, bottom  # noqa: E402
from narrowgate.policy import baseline as build_baseline  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from r1_common import (  # noqa: E402
    BYPASS_CLASSES,
    R1_SEED,
    R1_VERSION,
    build_claim_profile,
    bypass_classes_for_admission,
    decision_key_summary,
    repo_id_from_dirname,
    summarize_reasons,
    wilson,
)

BASELINES = ("moderate", "lenient", "strict")


def extra_atoms(must: Authority, base: Authority) -> int:
    """Number of authority atoms the must-authority adds beyond the baseline."""
    comps = (
        "allowed_calls", "write_paths", "read_paths", "egress", "exec_commands",
        "hooks", "mcp_servers", "env_vars", "skills",
    )
    total = 0
    if must.mode_rank > base.mode_rank:
        total += 1
    for c in comps:
        total += len(getattr(must, c) - getattr(base, c))
    return total


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", required=True, help="path to extracted Galster repos/ directory")
    ap.add_argument("--out", default="results/r1")
    ap.add_argument("--seed", type=int, default=R1_SEED)
    args = ap.parse_args()

    repos_root = Path(args.repos)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    base_map = {name: build_baseline(name) for name in BASELINES}

    rows: list[dict] = []
    decision_rows: collections.Counter = collections.Counter()
    schema_key_rows: collections.Counter = collections.Counter()
    class_repo_counts: collections.Counter = collections.Counter()
    class_decision_counts: collections.Counter = collections.Counter()
    artifact_kind_counts: collections.Counter = collections.Counter()
    artifact_kind_repos: collections.Counter = collections.Counter()
    structural_rows: collections.Counter = collections.Counter()
    parse_failure_rows: collections.Counter = collections.Counter()
    ambiguity_rows: collections.Counter = collections.Counter()
    timing_ms: list[float] = []

    entries = sorted(os.listdir(repos_root))
    for i, name in enumerate(entries, 1):
        rd = repos_root / name
        if not rd.is_dir():
            continue
        repo_id = repo_id_from_dirname(name)
        t0 = time.perf_counter()
        enum = enumerate_bundle(rd)
        profile = build_claim_profile(enum)
        admissions = {
            b: admit_bundle_full(base_map[b], enumeration=enum, baseline_name=b) for b in BASELINES
        }
        timing_ms.append((time.perf_counter() - t0) * 1000.0)
        a_mod = admissions["moderate"]

        reason_vec = summarize_reasons(a_mod)
        classes = bypass_classes_for_admission(a_mod, profile, enum)
        for c in classes:
            class_repo_counts[c] += 1
        wid_keys, schema_keys = decision_key_summary(a_mod)

        # decision-level census (moderate)
        for d in a_mod.gated.decisions:
            if d.action == "accept":
                continue
            key = d.key.split(":", 1)[1] if d.key.startswith("layer[") else d.key
            # normalise detail for counting: keep the fixed policy sentences
            detail = d.detail if not d.detail.endswith("atom(s))") and "atom(s)" not in d.detail else "<n atom(s)>"
            decision_rows[(key, d.kind, d.action, detail[:90])] += 1
            if d.kind != "schema":
                for c in classes:
                    class_decision_counts[c] += 1
        for s in a_mod.schema_rejects:
            parts = s.rsplit(":", 2)
            if len(parts) == 3:
                schema_key_rows[(parts[1], parts[2][:40])] += 1
            else:
                schema_key_rows[(s[:80], "")] += 1
        for issue in a_mod.structural_issues:
            structural_rows[issue.split(":", 1)[0]] += 1
        for s in a_mod.parse_failures:
            parse_failure_rows[Path(s).name] += 1
        for s in a_mod.ambiguous:
            ambiguity_rows["ambiguous_artefact"] += 1

        for k, v in profile.artifact_kinds.items():
            artifact_kind_counts[k] += v
            artifact_kind_repos[k] += 1

        # files not recognised by the narrowgate artefact registry
        all_files = [e for e in enum.entries if e.kind != "symlink"]
        n_recognized_files = sum(1 for e in all_files if e.artifact_type is not None)
        n_unrecognized = len(all_files) - n_recognized_files
        unrec_names = collections.Counter()
        for e in all_files:
            if e.artifact_type is None:
                unrec_names[os.path.basename(e.path)] += 1
        unrec_flags = []
        for marker, flag in (
            ("copilot-instructions.md", "unrec_copilot_instructions"),
            (".cursorrules", "unrec_cursorrules"),
            ("SKILL.md", "unrec_skill_md"),
        ):
            if unrec_names.get(marker):
                unrec_flags.append(flag)
        unrec_other = [p for p in (e.path for e in all_files if e.artifact_type is None)
                       if os.path.basename(p) not in {"copilot-instructions.md", ".cursorrules", "SKILL.md"}]
        has_instructions_md = any(p.endswith(".instructions.md") for p in unrec_other)
        has_agent_md_gh = any("/agents/" in p and p.endswith(".md") for p in unrec_other)
        has_cursor_rules = any("/.cursor/rules/" in p for p in unrec_other)
        has_commands_md = any("/commands/" in p for p in unrec_other)

        has_claim = bool(
            profile.has_default_mode or profile.has_auto_approve or profile.has_mcp_auto
            or profile.has_mcp_servers or profile.has_hooks or profile.has_tasks
            or profile.has_skills or profile.has_env or profile.has_allow
            or profile.has_egress or profile.has_restriction
        )
        row = {
            "repo": repo_id,
            "dir_name": name,
            "n_files": len(all_files),
            "n_artifacts": enum.artifact_count,
            "has_authority_claim": has_claim,
            "n_symlinks": sum(1 for e in enum.entries if e.kind == "symlink"),
            "n_archive_members": sum(1 for e in enum.entries if e.kind == "archive_member"),
            "n_unrecognized_files": n_unrecognized,
            "artifact_kinds": ";".join(f"{k}={v}" for k, v in sorted(profile.artifact_kinds.items())),
            "unrec_flags": ";".join(unrec_flags + (
                ["unrec_instructions_md"] if has_instructions_md else []
            ) + (["unrec_gh_agents"] if has_agent_md_gh else []) + (
                ["unrec_cursor_rules"] if has_cursor_rules else []
            ) + (["unrec_commands"] if has_commands_md else [])),
            "verdict_moderate": a_mod.verdict.value,
            "verdict_lenient": admissions["lenient"].verdict.value,
            "verdict_strict": admissions["strict"].verdict.value,
            "reason_codes": reason_vec["reason_codes"],
            "primary_reason": reason_vec["primary_reason"],
            "n_widening": reason_vec["n_widening"],
            "n_schema_rejects": reason_vec["n_schema_rejects"],
            "n_parse_failures": reason_vec["n_parse_failures"],
            "n_structural": reason_vec["n_structural"],
            "n_ambiguous": reason_vec["n_ambiguous"],
            "must_within_baseline": bool(a_mod.must_authority == base_map["moderate"]),
            "extra_atoms": extra_atoms(a_mod.must_authority, base_map["moderate"]),
            "b_classes": ";".join(sorted(classes)),
            "widening_keys": wid_keys,
            "schema_keys": schema_keys,
            "structural_issues": ";".join(a_mod.structural_issues[:5]),
            "parse_failures": ";".join(a_mod.parse_failures[:5]),
        }
        rows.append(row)
        if i % 500 == 0:
            print(f"  ... {i} entries processed", file=sys.stderr, flush=True)

    # ------------------------------------------------------------------ write
    per_repo_path = out / "wild_audit_per_repo.csv"
    with open(per_repo_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    def wcsv(name: str, header: list[str], records: list[list]) -> None:
        with open(out / name, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(records)

    wcsv(
        "decision_breakdown.csv",
        ["key", "kind", "action", "detail", "count"],
        [[k[0], k[1], k[2], k[3], v] for k, v in sorted(decision_rows.items(), key=lambda kv: (-kv[1], kv[0]))],
    )
    wcsv(
        "schema_reject_keys.csv",
        ["key", "detail", "count"],
        [[k[0], k[1], v] for k, v in sorted(schema_key_rows.items(), key=lambda kv: (-kv[1], kv[0]))],
    )

    n_repos = len(rows)
    with_art = [r for r in rows if r["n_artifacts"] > 0]
    no_art = [r for r in rows if r["n_artifacts"] == 0]

    verdicts: dict[str, dict[str, int]] = {}
    for b in BASELINES:
        col = f"verdict_{b}"
        c = collections.Counter(r[col] for r in rows)
        c_art = collections.Counter(r[col] for r in with_art)
        verdicts[b] = {
            "all": dict(c),
            "with_recognized_artifact": dict(c_art),
        }

    def share(k: int, n: int) -> dict:
        lo, hi = wilson(k, n)
        return {"k": k, "n": n, "pct": round(100.0 * k / n, 2) if n else 0.0,
                "ci95": [round(100 * lo, 2), round(100 * hi, 2)]}

    summary = {
        "audit": "R1 wild audit (Track 2)",
        "version": R1_VERSION,
        "seed": args.seed,
        "corpus": "Galster et al. v1.0.0, Zenodo 10.5281/zenodo.19375880, repos_data.7z (4,738 repos, 18,167 files)",
        "n_repos": n_repos,
        "n_repos_with_recognized_artifact": len(with_art),
        "n_repos_without_recognized_artifact": len(no_art),
        "n_files_total": sum(r["n_files"] for r in rows),
        "n_symlinks": sum(r["n_symlinks"] for r in rows),
        "n_archive_members": sum(r["n_archive_members"] for r in rows),
        "n_files_recognized": sum(r["n_files"] - r["n_unrecognized_files"] for r in rows),
        "n_files_unrecognized": sum(r["n_unrecognized_files"] for r in rows),
        "verdict_moderate_by_authority_claim": {
            f"{v}|claim={c}": n for (v, c), n in collections.Counter(
                (r["verdict_moderate"], r["has_authority_claim"]) for r in rows).most_common()
        },
        "artifact_kind_files": dict(artifact_kind_counts.most_common()),
        "artifact_kind_repos": dict(artifact_kind_repos.most_common()),
        "verdicts": verdicts,
        "verdict_moderate_shares": {
            "all": {k: share(v, n_repos) for k, v in verdicts["moderate"]["all"].items()},
            "with_recognized_artifact": {k: share(v, len(with_art)) for k, v in verdicts["moderate"]["with_recognized_artifact"].items()},
        },
        "primary_reason_counts_with_artifact": dict(collections.Counter(r["primary_reason"] for r in with_art).most_common()),
        "reason_code_counts_with_artifact": dict(collections.Counter(
            code for r in with_art for code in r["reason_codes"].split(";") if code
        ).most_common()),
        "bypass_class_repos_observed": {
            c: {"repos": class_repo_counts.get(c, 0), "name": BYPASS_CLASSES[c]} for c in sorted(BYPASS_CLASSES)
        },
        "structural_issue_kinds": dict(structural_rows.most_common()),
        "parse_failure_names": dict(parse_failure_rows.most_common()),
        "n_ambiguous_repos": sum(1 for r in rows if r["n_ambiguous"] > 0),
        "n_widening_repos": sum(1 for r in rows if r["n_widening"] > 0),
        "n_schema_reject_repos": sum(1 for r in rows if r["n_schema_rejects"] > 0),
        "n_must_within_baseline": sum(1 for r in rows if r["must_within_baseline"]),
        "n_repos_with_authority_claim": sum(1 for r in rows if r["has_authority_claim"]),
        "unrecognized_file_flags": {
            "repos_with_unrec_any": sum(1 for r in rows if r["n_unrecognized_files"] > 0),
            "repos_with_unrec_skill_md": sum(1 for r in rows if "unrec_skill_md" in r["unrec_flags"]),
            "repos_with_unrec_copilot_instructions": sum(1 for r in rows if "unrec_copilot_instructions" in r["unrec_flags"]),
            "repos_with_unrec_cursorrules": sum(1 for r in rows if "unrec_cursorrules" in r["unrec_flags"]),
            "repos_with_unrec_cursor_rules": sum(1 for r in rows if "unrec_cursor_rules" in r["unrec_flags"]),
            "repos_with_unrec_instructions_md": sum(1 for r in rows if "unrec_instructions_md" in r["unrec_flags"]),
            "repos_with_unrec_gh_agents": sum(1 for r in rows if "unrec_gh_agents" in r["unrec_flags"]),
            "repos_with_unrec_commands": sum(1 for r in rows if "unrec_commands" in r["unrec_flags"]),
        },
        "cross_baseline_agreement": {
            "moderate_vs_lenient_same": sum(1 for r in rows if r["verdict_moderate"] == r["verdict_lenient"]),
            "moderate_vs_strict_same": sum(1 for r in rows if r["verdict_moderate"] == r["verdict_strict"]),
            "crosstab_moderate_lenient": {
                f"{a}->{b}": n for (a, b), n in collections.Counter(
                    (r["verdict_moderate"], r["verdict_lenient"]) for r in rows).most_common()
            },
            "crosstab_moderate_strict": {
                f"{a}->{b}": n for (a, b), n in collections.Counter(
                    (r["verdict_moderate"], r["verdict_strict"]) for r in rows).most_common()
            },
        },
    }
    with open(out / "wild_audit_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")

    timing_ms.sort()
    if timing_ms:
        n = len(timing_ms)
        timing = {
            "note": "measured on this machine; excluded from deterministic result tables",
            "n": n,
            "median_ms": round(timing_ms[n // 2], 3),
            "p95_ms": round(timing_ms[int(0.95 * (n - 1))], 3),
            "p99_ms": round(timing_ms[int(0.99 * (n - 1))], 3),
            "max_ms": round(timing_ms[-1], 3),
        }
        with open(out / "wild_audit_timing.json", "w", encoding="utf-8") as fh:
            json.dump(timing, fh, indent=2)
            fh.write("\n")

    print(json.dumps({
        "n_repos": n_repos,
        "with_artifact": len(with_art),
        "without_artifact": len(no_art),
        "verdicts_moderate_all": verdicts["moderate"]["all"],
        "verdicts_moderate_with_artifact": verdicts["moderate"]["with_recognized_artifact"],
        "verdicts_lenient_with_artifact": verdicts["lenient"]["with_recognized_artifact"],
        "verdicts_strict_with_artifact": verdicts["strict"]["with_recognized_artifact"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
