#!/usr/bin/env python3
"""R1b(e): miss analysis — authority-bearing declarations in artefacts that
narrowgate's artefact registry does not classify.

The Galster et al. snapshot contains artefact families outside narrowgate's
15-pattern registry (e.g. .github/skills/**/SKILL.md, .github/agents/*.md,
.claude/commands/*.md, .github/instructions/*.instructions.md, .cursorrules,
.cursor/rules/*.mdc).  This script scans those unrecognised files for structured
permission-bearing declarations (front-matter allowed-tools / tools /
disallowedTools / permissions, JSON permission keys) and reports how many
repositories carry them, separately for Admitted and blocked bundles.

Usage:
    python scripts/r1b/miss_analysis_r1b.py \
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

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
os.environ["NARROWGATE_PARAMETERS_PATH"] = "docs/spec_snapshot/r1b_model_parameters.json"

from narrowgate.artifacts import enumerate_bundle  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))

_FM = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_RISKY_TEXT = re.compile(r"(autoApprove|bypassPermissions|defaultMode|enableAllProjectMcpServers|permissions\.allow|allowed-tools)", re.I)


def front_matter(text: str) -> dict | None:
    m = _FM.match(text)
    if not m:
        return None
    try:
        doc = yaml.safe_load(m.group(1))
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


def has_permission_decl(doc: dict) -> list[str]:
    hits = []
    for k in ("allowed-tools", "allowed_tools", "tools", "allowedTools", "disallowedTools", "disallowed-tools", "permissions"):
        if k in doc:
            v = doc.get(k)
            if isinstance(v, str) and v.strip():
                hits.append(k)
            elif isinstance(v, (list, tuple, dict)) and v:
                hits.append(k)
    return hits


def family(path: str) -> str:
    p = "/" + path.lower()
    b = p.rsplit("/", 1)[-1]
    if b == "skill.md" and "/.github/skills/" in p:
        return "github_skills_skill_md"
    if b == "skill.md" and ("/.gemini/skills/" in p or "/.agents/skills/" in p or "/.cursor/skills/" in p or "/skills/" in p):
        return "other_skills_skill_md"
    if "/agents/" in p and p.endswith(".md"):
        return "github_agents_md"
    if "/commands/" in p or "/prompts/" in p:
        return "commands_md"
    if b == "copilot-instructions.md":
        return "copilot_instructions_md"
    if b.endswith(".instructions.md"):
        return "instructions_md"
    if b == ".cursorrules":
        return "cursorrules"
    if "/.cursor/rules/" in p:
        return "cursor_rules_mdc"
    return "other"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", required=True)
    ap.add_argument("--out", default="results/r1")
    args = ap.parse_args()
    repos_root = Path(args.repos)
    out = Path(args.out)

    verdict = {r["repo"]: r["verdict_moderate"] for r in csv.DictReader(open(out / "wild_audit_per_repo.csv", newline="", encoding="utf-8"))}

    fam_hits = collections.Counter()
    fam_repos = collections.defaultdict(set)
    repo_hits: dict[str, list[str]] = collections.defaultdict(list)
    text_only = collections.Counter()
    examples = collections.defaultdict(list)

    for name in sorted(os.listdir(repos_root)):
        rd = repos_root / name
        if not rd.is_dir():
            continue
        repo = name.replace("§", "/")
        enum = enumerate_bundle(rd)
        for entry in enum.artifacts() if False else enum.entries:
            if entry.artifact_type is not None or entry.kind == "symlink" or entry.data is None:
                continue
            path = entry.path
            fam = family(path)
            text = entry.data.decode("utf-8", errors="ignore")
            hits: list[str] = []
            if path.lower().endswith(".md"):
                doc = front_matter(text)
                if doc:
                    hits = has_permission_decl(doc)
            if not hits and _RISKY_TEXT.search(text):
                text_only[fam] += 1
            if hits:
                fam_hits[fam] += 1
                fam_repos[fam].add(repo)
                repo_hits[repo].append(f"{path}:{','.join(hits)}")
                if len(examples[fam]) < 3:
                    examples[fam].append(f"{repo} :: {path} :: {','.join(hits)}")

    admitted_miss = sorted(r for r, h in repo_hits.items() if verdict.get(r) == "admit")
    blocked_with = sorted(r for r, h in repo_hits.items() if verdict.get(r) in ("rewrite", "reject"))

    rows = []
    for fam, k in fam_hits.most_common():
        repos = fam_repos[fam]
        n_admit = sum(1 for r in repos if verdict.get(r) == "admit")
        rows.append([fam, k, len(repos), n_admit, len(repos) - n_admit, " | ".join(examples[fam])])

    with open(out / "miss_analysis_unrecognized_declarations.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path_family", "files_with_permission_decl", "repos", "repos_admitted", "repos_blocked", "examples"])
        w.writerows(rows)

    summary = {
        "note": "structured permission-bearing declarations in files NOT classified by narrowgate's R1b artefact registry (17 types, 38 patterns)",
        "repos_with_unrecognized_permission_decl": len(repo_hits),
        "repos_admitted_with_unrecognized_permission_decl": len(admitted_miss),
        "repos_blocked_with_unrecognized_permission_decl": len(blocked_with),
        "by_path_family": {
            fam: {"files": int(k), "repos": len(fam_repos[fam]),
                  "repos_admitted": sum(1 for r in fam_repos[fam] if verdict.get(r) == "admit")}
            for fam, k in fam_hits.most_common()
        },
        "text_only_keyword_files": dict(text_only.most_common()),
        "admitted_examples": [f"{r} :: {repo_hits[r][0]}" for r in admitted_miss[:25]],
    }
    with open(out / "miss_analysis_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
