#!/usr/bin/env python3
"""R1(c): compare narrowgate's admission verdicts with the static scanner of
Kapner et al. (arXiv:2609.07360) on the same Galster et al. v1.0.0 corpus.

Kapner et al. release their scanner (``harness-eval``,
https://github.com/redhat-community-ai-tools/harness-eval, Apache-2.0) but the
experiment repository that held the 3,171-repository snapshot returns HTTP 404
from this environment (checked 2026-12-27), so a record-to-record comparison is
impossible.  Instead the released scanner is run, offline and in-process, on
the same 4,738-repository bundle that narrowgate sees, and the per-repository
flags are cross-tabulated.

The scanner version used is the repository HEAD cloned on 2026-12-27
(pyproject version 8.3.0); the paper analysed scanner 7.15.0 records.

This script is resumable: each repository's result is appended to a JSONL
checkpoint and finished repositories are skipped on rerun.

Usage:
    python scripts/r1/run_kapner_compare.py \
        --repos /path/to/galster/extracted/repos \
        --out results/r1 \
        --harness-eval-src /path/to/harness-eval/src \
        --max-seconds 240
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

_HERE = Path(__file__).resolve().parent


def _rule_category(rule_id: str) -> str | None:
    """Kapner-category flags over harness-eval rule ids (v8.3.0).

    Mapping to the paper's six reported categories (arXiv:2609.07360 §4.1):
      K1 unpinned MCP declaration     -> mcp/unpinned-package
      K2 broad execution grant        -> cross/overpermissive-grants
      K3 broad skill tool preapproval -> content/allowed-tools-auto-approve
      K4 agent description missing    -> agent/description-required
      K5 skill without frontmatter    -> frontmatter/format-valid
      K6 skill description missing    -> frontmatter/description-required
    Additional harness-eval security rules reported separately:
      X1 hooks/permission-prompt-disabled, X2 security/dangerous-permission-grant,
      X3 hooks/pre-trust-permissions, X4 agent/excessive-permissions,
      X5 mcp/auto-approve-risk, X6 config/dangerous-autonomy.
    """
    return {
        "mcp/unpinned-package": "K1_unpinned_mcp",
        "cross/overpermissive-grants": "K2_broad_exec_grant",
        "content/allowed-tools-auto-approve": "K3_skill_tool_preapproval",
        "agent/description-required": "K4_agent_description_missing",
        "frontmatter/format-valid": "K5_skill_frontmatter",
        "frontmatter/description-required": "K6_skill_description_missing",
        "hooks/permission-prompt-disabled": "X1_permission_prompt_disabled",
        "security/dangerous-permission-grant": "X2_dangerous_permission_grant",
        "hooks/pre-trust-permissions": "X3_pre_trust_permissions",
        "agent/excessive-permissions": "X4_agent_excessive_permissions",
        "mcp/auto-approve-risk": "X5_mcp_auto_approve_risk",
        "config/dangerous-autonomy": "X6_dangerous_autonomy",
    }.get(rule_id)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", required=True)
    ap.add_argument("--out", default="results/r1")
    ap.add_argument("--harness-eval-src", required=True)
    ap.add_argument("--max-seconds", type=float, default=240.0)
    ap.add_argument("--limit", type=int, default=0, help="stop after N new repos (0 = no limit)")
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.harness_eval_src).resolve()))

    from harness_eval.config.presets import lint_rules, with_skill_token_budget
    from harness_eval.core.setup import discover_setup
    from harness_eval.inspection.engine import build_scan_catalog, inspect_setup

    repos_root = Path(args.repos)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ckpt = out / "kapner_compare_per_repo.jsonl"

    done: set[str] = set()
    if ckpt.exists():
        for line in ckpt.read_text(encoding="utf-8").splitlines():
            if line.strip():
                done.add(json.loads(line)["dir_name"])

    config_rules = with_skill_token_budget(lint_rules("recommended", everything=True), None)

    t_start = time.time()
    processed = 0
    with open(ckpt, "a", encoding="utf-8") as fh:
        for name in sorted(os.listdir(repos_root)):
            rd = repos_root / name
            if not rd.is_dir() or name in done:
                continue
            if time.time() - t_start > args.max_seconds:
                break
            if args.limit and processed >= args.limit:
                break
            rec: dict = {"dir_name": name, "repo": name.replace("§", "/"), "error": ""}
            try:
                setup = discover_setup(name=name, path=str(rd))
                catalog = build_scan_catalog(str(rd))
                results = inspect_setup(setup, config_rules, catalog=catalog)
                rules = collections.Counter()
                flags: set[str] = set()
                for item in results:
                    for d in item.diagnostics:
                        rules[d.rule_id] += 1
                        cat = _rule_category(d.rule_id)
                        if cat:
                            flags.add(cat)
                rec["n_components"] = len(results)
                rec["n_findings"] = sum(rules.values())
                rec["flags"] = sorted(flags)
                rec["rules"] = dict(rules.most_common(20))
            except Exception as exc:  # pragma: no cover - defensive record
                rec["error"] = f"{type(exc).__name__}: {exc}"
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            processed += 1
            if processed % 250 == 0:
                print(f"  ... {processed} new repos (elapsed {time.time()-t_start:.0f}s)", file=sys.stderr, flush=True)

    total_done = len(done) + processed
    print(json.dumps({"processed_now": processed, "total_done": total_done}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
