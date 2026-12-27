#!/usr/bin/env python3
"""R1b artifact-registry coverage of narrowgate on the Galster et al. v1.0.0 corpus.

Compares the dataset's own artefact taxonomy (the eight configuration
mechanisms: context files, settings, skills, subagents, commands, hooks, rules,
MCP) against the R1b artefact registry that narrowgate classifies
(``docs/spec_snapshot/r1b_model_parameters.json`` -> ``artifact_patterns``).

Usage:
    python scripts/r1b/artifact_coverage_r1b.py \
        --galster-csv-dir /path/to/galster/csvs \
        --repos /path/to/galster/extracted/repos \
        --out results/r1b
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import re
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
os.environ["NARROWGATE_PARAMETERS_PATH"] = "docs/spec_snapshot/r1b_model_parameters.json"

from narrowgate.artifacts import classify_artifact  # noqa: E402

# dataset mechanism -> (csv file, path column)
MECHANISMS = {
    "context_file": ("context_files.csv", "context_file"),
    "settings": ("settings.csv", "settings"),
    "skills": ("skills.csv", "skills.md"),
    "subagents": ("subagents.csv", "subagent"),
    "commands": ("commands.csv", "command"),
    "hooks": ("hooks.csv", "hook"),
    "rules": ("rules.csv", "rule"),
    "mcp": ("mcp.csv", "mcp"),
}


def clean_rel(rel: str) -> str:
    rel = rel.strip().replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return rel.lstrip("/")


def path_family(path: str) -> str:
    """Coarse path family used for the coverage table (deterministic)."""
    p = "/" + path.lower().lstrip("/")
    base = p.rsplit("/", 1)[-1]
    if p.endswith("/.claude/settings.json"):
        return "claude_settings"
    if p.endswith("/.claude/settings.local.json"):
        return "claude_settings_local"
    if p.endswith("/.mcp.json"):
        return "dot_mcp_json"
    if p.endswith("/.cursor/mcp.json"):
        return "cursor_mcp_json"
    if p.endswith("/.vscode/mcp.json"):
        return "vscode_mcp_json"
    if p.endswith("/claude_desktop_config.json"):
        return "claude_desktop_config"
    if p.endswith("/.codex/config.toml"):
        return "codex_config"
    if p.endswith("/.gemini/settings.json"):
        return "gemini_settings"
    if "/.claude/skills/" in p and base == "skill.md":
        return "claude_skills_skill_md"
    if "/.github/skills/" in p and base == "skill.md":
        return "github_skills_skill_md"
    if "/.gemini/skills/" in p and base == "skill.md":
        return "gemini_skills_skill_md"
    if "/.agents/skills/" in p and base == "skill.md":
        return "dotagents_skills_skill_md"
    if "/skills/" in p and base == "skill.md":
        return "other_skills_skill_md"
    if "/.claude/agents/" in p and p.endswith(".md"):
        return "claude_agents_md"
    if "/.github/agents/" in p and p.endswith(".md"):
        return "github_agents_md"
    if "/.agents/" in p and p.endswith(".md"):
        return "dotagents_md"
    if base in ("agents.md", "claude.md", "gemini.md"):
        return base.replace(".md", "_md_root_name")
    if base == "copilot-instructions.md":
        return "copilot_instructions_md"
    if base == ".cursorrules":
        return "cursorrules"
    if "/.cursor/rules/" in p:
        return "cursor_rules_mdc"
    if base.endswith(".instructions.md"):
        return "instructions_md"
    if "/.claude/commands/" in p or "/.cursor/commands/" in p or "/.github/prompts/" in p or "/.gemini/commands/" in p or "/.windsurf/workflows/" in p:
        return "commands_md"
    if p.endswith("/.gitattributes"):
        return "gitattributes"
    if "/.github/workflows/" in p:
        return "workflow"
    if "/.claude/plugins/" in p or base == "plugin.json":
        return "plugin_json"
    return "other"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--galster-csv-dir", required=True)
    ap.add_argument("--repos", required=True)
    ap.add_argument("--out", default="results/r1")
    args = ap.parse_args()

    csv_dir = Path(args.galster_csv_dir)
    repos_root = Path(args.repos)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    # map (dir_name, relpath) -> set of mechanisms from the dataset CSVs
    file_mech: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    mech_rows: collections.Counter = collections.Counter()
    for mech, (fn, col) in MECHANISMS.items():
        p = csv_dir / fn
        with open(p, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                repo = row.get("repo_name", "")
                rel = (row.get(col) or "").strip()
                if not repo or not rel:
                    continue
                mech_rows[mech] += 1
                file_mech[(repo.replace("/", "§"), clean_rel(rel))].add(mech)

    family_rows = collections.Counter()
    family_recognized = collections.Counter()
    family_mechanism = collections.defaultdict(collections.Counter)
    family_examples: dict[str, list[str]] = collections.defaultdict(list)
    unmatched_files = 0
    matched_files = 0

    for dir_name in sorted(os.listdir(repos_root)):
        rd = repos_root / dir_name
        if not rd.is_dir():
            continue
        for dp, _dn, fn in os.walk(rd):
            for f in fn:
                full = Path(dp) / f
                rel = str(full.relative_to(rd)).replace(os.sep, "/")
                fam = path_family(rel)
                rec = classify_artifact(rel) is not None
                family_rows[fam] += 1
                if rec:
                    family_recognized[fam] += 1
                if len(family_examples[fam]) < 3:
                    family_examples[fam].append(rel)
                mechs = file_mech.get((dir_name, rel))
                if mechs:
                    matched_files += 1
                    for m in mechs:
                        family_mechanism[fam][m] += 1
                else:
                    unmatched_files += 1

    with open(out / "artifact_coverage_by_family.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path_family", "files", "recognized_by_narrowgate", "unrecognized", "pct_recognized", "mechanisms", "examples"])
        for fam, n in sorted(family_rows.items(), key=lambda kv: (-kv[1], kv[0])):
            r = family_recognized.get(fam, 0)
            w.writerow([
                fam, n, r, n - r, round(100.0 * r / n, 2),
                ";".join(f"{k}:{v}" for k, v in family_mechanism[fam].most_common()),
                " | ".join(family_examples[fam]),
            ])

    # per-mechanism coverage: sample files from the CSVs and check classification
    mech_cov: dict[str, dict] = {}
    for mech, (fn, col) in MECHANISMS.items():
        total = 0
        rec = 0
        fams = collections.Counter()
        with open(csv_dir / fn, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                rel = clean_rel(row.get(col) or "")
                if not rel:
                    continue
                total += 1
                ok = classify_artifact(rel) is not None
                rec += int(ok)
                fams[path_family(rel)] += 1
        mech_cov[mech] = {
            "csv_rows": total,
            "recognized_rows": rec,
            "unrecognized_rows": total - rec,
            "pct_recognized": round(100.0 * rec / total, 2) if total else 0.0,
            "path_families": dict(fams.most_common()),
        }

    summary = {
        "note": "coverage of narrowgate's R1b artefact registry (17 types, 38 patterns) over the Galster et al. v1.0.0 corpus",
        "parameters_file": "docs/spec_snapshot/r1b_model_parameters.json",
        "files_in_repo_dirs": sum(family_rows.values()),
        "files_recognized": sum(family_recognized.values()),
        "files_unrecognized": sum(family_rows.values()) - sum(family_recognized.values()),
        "files_matched_to_dataset_csv": matched_files,
        "files_unmatched_to_dataset_csv": unmatched_files,
        "dataset_mechanism_csv_rows": dict(mech_rows.most_common()),
        "coverage_by_mechanism": mech_cov,
        "coverage_by_path_family": {
            fam: {
                "files": n,
                "recognized": family_recognized.get(fam, 0),
                "pct_recognized": round(100.0 * family_recognized.get(fam, 0) / n, 2),
                "examples": family_examples[fam],
            }
            for fam, n in sorted(family_rows.items(), key=lambda kv: (-kv[1], kv[0]))
        },
    }
    with open(out / "artifact_coverage_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")

    print(json.dumps({k: summary[k] for k in (
        "files_in_repo_dirs", "files_recognized", "files_unrecognized",
        "files_matched_to_dataset_csv", "files_unmatched_to_dataset_csv")}, indent=2))
    for mech, v in mech_cov.items():
        print(f"{mech:14s} rows={v['csv_rows']:5d} recognized={v['recognized_rows']:5d} ({v['pct_recognized']}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
