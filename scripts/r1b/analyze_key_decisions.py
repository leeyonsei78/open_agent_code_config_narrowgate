#!/usr/bin/env python3
"""Evidence tables for the R1b key refinement.

1. ``r1_schema_reject_keys_by_artifact.csv`` — every R1 schema-reject key broken
   down by the artefact kind (projection family) that produced it.  Scans the
   R1-blocked bundles with the *Phase 1* parameter snapshot.
2. ``non_authority_key_decisions.csv`` — the decision taken for every such key
   under R1b (added to ``non_authority_keys`` / mapped through
   ``legacy_aliases`` / explicitly excluded) with its reason.

Usage:
    python scripts/r1b/analyze_key_decisions.py --repos /path/to/galster/extracted/repos --out results/r1b
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
# this script evaluates the R1 baseline: make sure the Phase 1 snapshot is active
os.environ.pop("NARROWGATE_PARAMETERS_PATH", None)

from narrowgate import params  # noqa: E402
from narrowgate.artifacts import enumerate_bundle  # noqa: E402
from narrowgate.merge import project_artifact  # noqa: E402
from narrowgate.parsers.dialects import must_parse_artifact  # noqa: E402

R1 = _REPO_ROOT / "results" / "r1"
R1B_PARAMETERS = _REPO_ROOT / "docs" / "spec_snapshot" / "r1b_model_parameters.json"
PHASE1_PARAMETERS = _REPO_ROOT / "docs" / "spec_snapshot" / "phase1_model_parameters.json"

# ---------------------------------------------------------------------------
# rationale categories for keys added to non_authority_keys
# ---------------------------------------------------------------------------
_ADDED_RATIONALE: dict[str, str] = {
    # claude_settings
    "attribution": "documented Claude Code attribution setting (commit/PR text); no authority component",
    "companyAnnouncements": "documented Claude Code UI announcements; no authority component",
    "availableModels": "documented restriction allow-list (take-whole, narrows the model choice); narrowing only",
    "effortLevel": "reasoning-effort setting; no authority component",
    "spinnerVerbs": "UI spinner customisation; no authority component",
    "plansDirectory": "plan-mode output directory setting; no authority component",
    "respectGitignore": "file-search ignore behaviour setting; no authority component",
    "showTurnDuration": "UI setting; no authority component",
    "thinkingMode": "model thinking-behaviour setting; no authority component",
    "disableBypassPermissionsMode": "documented hardening lock (narrows; snapshot table 'lock' kind)",
    # skill_md / command_md / agent_md / context_md / agents_md metadata
    "compatibility": "Agent Skills specification field (optional compatibility note); metadata",
    "title": "display/doc title; metadata",
    "user-invokable": "variant spelling of documented skill metadata user-invocable; metadata",
    "user_invocable": "snake_case spelling of documented skill metadata user-invocable; metadata",
    "args": "argument metadata; no authority component",
    "arguments": "argument definitions metadata; no authority component",
    "parameters": "argument definitions metadata; no authority component",
    "tags": "doc/metadata tags; no authority component",
    "dependencies": "declared dependency metadata; no harness permission semantics",
    "author": "document metadata",
    "alwaysApply": "Cursor rule application flag; metadata",
    "globs": "Cursor/instruction file-scope metadata (which files the rule applies to)",
    "applyTo": "GitHub Copilot instruction/agent file-scope metadata",
    "applies_to": "snake_case variant of applyTo; metadata",
    "appliesTo": "camelCase variant of applyTo; metadata",
    "category": "doc metadata",
    "changelog": "doc metadata",
    "created": "doc metadata",
    "date": "doc metadata",
    "discussions-to": "EIP-style doc metadata",
    "eip": "EIP-style doc metadata",
    "status": "doc metadata",
    "type": "doc metadata",
    "analyzed_commits": "doc metadata",
    "autoTrigger": "skill auto-trigger condition metadata (file-edit glob); no authority component",
    "last_updated": "doc metadata",
    "requires": "declared requirement metadata; no harness permission semantics",
    "self_updating": "doc-maintenance flag; no authority component",
    "source": "doc metadata",
    "skill_name": "doc metadata",
    "effort": "reasoning-effort setting; no authority component",
    "priority": "doc metadata",
    "role": "doc metadata",
    "memory": "documented sub-agent memory-scope field; metadata",
    "maxTurns": "documented sub-agent turn limit; narrowing/metadata",
    "max_turns": "snake_case spelling of maxTurns; narrowing/metadata",
    "disallowedTools": "documented sub-agent tool restriction (narrows); narrowing only",
    "disallowed_tools": "snake_case spelling of disallowedTools; narrowing only",
    "argument-hint": "documented argument hint; metadata",
    "background": "sub-agent background flag; metadata",
    "context": "documented skill/command context-mode field (fork/inline) or instruction-file scope; metadata",
    "readonly": "read-only restriction flag; narrowing only",
    "handoffs": "GitHub Copilot agent/prompt handoff targets; metadata",
    "target": "GitHub Copilot agent target platform; metadata",
    "infer": "GitHub Copilot agent auto-selection flag; metadata",
    "display_name": "display name; metadata",
    "disable-model-invocation": "documented skill/command metadata (no model auto-invocation); metadata",
    "is_background": "sub-agent background flag; metadata",
    "scope": "Cursor rule scope metadata",
    "about": "doc metadata",
    "manual": "Cursor rule manual-application flag; metadata",
    "always_on": "snake_case variant of alwaysApply; metadata",
    "trigger": "rule trigger metadata (always_on); metadata",
    "stack": "doc metadata",
    "excludeAgent": "GitHub Copilot instruction exclude-target metadata",
    "excludeFrom": "instruction exclude-target metadata",
    "usage": "doc metadata",
    "complexity": "doc metadata",
    "interaction": "doc metadata",
    "id": "doc metadata",
    "path": "doc metadata",
    "paths": "doc metadata",
    "template": "doc metadata",
    "license": "documented metadata",
    "version": "documented metadata",
    "name": "documented name metadata",
    "description": "documented description metadata",
    "model": "documented model metadata",
    "metadata": "documented metadata block",
    "agent": "documented skill/command agent field (which sub-agent executes it); metadata",
    "context_md": "context family",
    # other families
    "inputs": "documented VS Code MCP input-variable metadata",
    "telemetry": "Gemini CLI telemetry setting; no authority component",
    "debug": "Gemini CLI debug setting; no authority component",
    "disabledTools": "Gemini CLI tool restriction (narrows); narrowing only",
    "advanced": "Gemini CLI advanced UI/URL-template setting; no authority component",
    "codeAssist": "Gemini CLI system-instruction text; no authority component",
    "ide": "Gemini CLI IDE integration setting; no authority component",
    "project_doc_fallback_filenames": "documented Codex CLI project-doc filename list; metadata",
    "project_doc_max_bytes": "documented Codex CLI project-doc size limit; metadata",
    "model_instructions_file": "documented Codex CLI instructions-file path (context); metadata",
}

# ---------------------------------------------------------------------------
# explicit exclusions: key -> reason (authority-capable / malformed / undocumented)
# ---------------------------------------------------------------------------
_AUTHORITY_EXCLUSIONS: dict[str, str] = {
    "enabledPlugins": "plugin enablement: a plugin can ship permissions.allow, hooks, skills and MCP servers (e.g. ClipboardHealth/core-utils plugin core/.claude-plugin/settings.json contains permissions.allow) -> authority-relevant, kept fail-closed",
    "extraKnownMarketplaces": "registers external plugin marketplaces (supply of plugin code/config) -> authority-relevant, kept fail-closed",
    "plugins": "plugin configuration/enablement -> authority-relevant, kept fail-closed",
    "sandbox": "sandbox configuration can alter permission enforcement -> authority-relevant, kept fail-closed",
    "enableHooks": "enables repository hooks (executable content) -> authority-relevant, kept fail-closed",
    "tools": "tool configuration; name collides with the tool-grant key -> kept fail-closed (cloudflare uses it as an undocumented blocked_paths restriction)",
    "defaultMode": "mode override key (documented only as permissions.defaultMode) -> authority-bearing, kept fail-closed",
    "auto_execute": "custom skill auto-execution flag -> authority-adjacent, kept fail-closed",
    "enabled": "custom skill enablement flag -> kept fail-closed",
    "invoke_method": "custom skill invocation-mode flag -> kept fail-closed",
    "allowed-prompts": "permission-bearing prompt/tool allow list -> authority-bearing, kept fail-closed",
    "allowed_prompts": "permission-bearing prompt/tool allow list -> authority-bearing, kept fail-closed",
    "skills": "sub-agent field that preloads skills, or malformed settings value -> authority-adjacent, kept fail-closed",
    "permissionMode": "sub-agent permission-mode override -> authority-bearing, kept fail-closed",
    "mcpServers": "MCP server declaration -> authority-bearing, kept fail-closed",
    "mcp-servers": "GitHub Copilot MCP server declaration -> authority-bearing, kept fail-closed",
    "capabilities": "capability/tool list (runSubagent, edit, terminal) -> authority-bearing, kept fail-closed",
    "features": "Codex feature flag (codex_hooks = true enables hooks) -> authority-relevant, kept fail-closed",
    "security": "Gemini CLI security/auth settings -> kept fail-closed",
    "scripts": "command/script map (in fenced JSON) -> kept fail-closed",
    "enableAllProjectMcpServers": "MCP blanket approval -> authority-bearing",
    "permissions": "permissions block -> authority-bearing",
    "allowedMcpServers": "restriction allow-list (take-whole) -> modelled key, not a metadata key",
    "dangerouslyDisableSandbox": "sandbox bypass -> authority-relevant, kept fail-closed",
}
_MALFORMED = {
    "hooks.PreToolUse", "hooks.SubagentStop", "tools", "permissions", "skills",
    "mcpServers.notion.env", "tools.autoAccept", "Description", "(note to LLMs",
}
_UNDOCUMENTED_NOTE = "undocumented repository-specific front-matter / JSON code-block key (not harness configuration metadata) -> kept fail-closed"


def _excluded_reason(kind: str, key: str, detail: str) -> str:
    if key in _AUTHORITY_EXCLUSIONS:
        return _AUTHORITY_EXCLUSIONS[key]
    if "invalid" in (detail or "").lower():
        return "malformed value -> fail-closed (R6/R7)"
    if key in _MALFORMED:
        return "malformed front-matter/value -> fail-closed"
    if key.startswith(("mcpServers.", "mcp_servers.")):
        return "MCP server entry sub-key (not modelled) -> kept fail-closed"
    if key.startswith("@") or key.startswith("$"):
        return "JSON code-block key inside AGENTS.md/CLAUDE.md fenced JSON (not configuration) -> kept fail-closed"
    if key.endswith("Command") or key.endswith("Command"):
        return "undocumented command-name setting -> kept fail-closed"
    if key in {"Description"}:
        return "case-variant of description (YAML keys are case-sensitive) -> kept fail-closed"
    if key in {"montage-mcp-server"}:
        return "non-standard top-level MCP server entry in .mcp.json -> blocked (fail-closed)"
    return _UNDOCUMENTED_NOTE


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", required=True)
    ap.add_argument("--out", default="results/r1b")
    args = ap.parse_args()
    repos_root = Path(args.repos)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    phase1 = json.loads(PHASE1_PARAMETERS.read_text(encoding="utf-8"))
    r1b = json.loads(R1B_PARAMETERS.read_text(encoding="utf-8"))

    # ---- 1. scan R1-blocked bundles with the Phase 1 snapshot -------------------
    rows = list(csv.DictReader(open(R1 / "wild_audit_per_repo.csv", newline="", encoding="utf-8")))
    blocked = [r for r in rows if r["verdict_moderate"] != "admit" and r["schema_keys"]]
    key_by_kind: collections.Counter = collections.Counter()
    example: dict[tuple[str, str], str] = {}
    for r in blocked:
        rd = repos_root / r["dir_name"]
        enum = enumerate_bundle(rd)
        for e in enum.artifacts():
            kind = e.artifact_type or ""
            parsed = must_parse_artifact(kind, e.data or b"")
            if not parsed.ok:
                continue
            for doc in parsed.distinct_documents:
                try:
                    layer = project_artifact(kind, doc, source_role=e.source_role)
                except Exception as exc:  # pragma: no cover - defensive
                    key_by_kind[(kind, "<projection>", "invalid")] += 1
                    example.setdefault((kind, "<projection>"), f"{r['repo']}::{e.path}")
                    continue
                for k in layer.unknown_keys:
                    key_by_kind[(kind, k, "unknown")] += 1
                    example.setdefault((kind, k), f"{r['repo']}::{e.path}")
                for k in layer.invalid:
                    key_by_kind[(kind, k, "invalid")] += 1
                    example.setdefault((kind, k), f"{r['repo']}::{e.path}")

    with open(out / "r1_schema_reject_keys_by_artifact.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["artifact_kind", "key", "detail", "count", "example"])
        for (kind, key, det), n in sorted(key_by_kind.items(), key=lambda kv: (-kv[1], kv[0])):
            w.writerow([kind, key, det, n, example.get((kind, key), "")])

    # ---- 2. decisions ------------------------------------------------------------
    p1_na = phase1["non_authority_keys"]
    r1b_na = r1b["non_authority_keys"]
    r1b_alias = r1b["legacy_aliases"]

    decision_rows = []
    seen: set[tuple[str, str]] = set()
    for (kind, key, det), n in sorted(key_by_kind.items(), key=lambda kv: (-kv[1], kv[0])):
        fam = kind or ""
        added = key in r1b_na.get(fam, []) and key not in p1_na.get(fam, [])
        aliased = key in r1b_alias.get(fam, {})
        if added:
            decision = "added_non_authority"
            reason = _ADDED_RATIONALE.get(key, "documented metadata key (R1b review)")
        elif aliased:
            decision = "alias_authority_key"
            reason = (
                f"spelling variant of an authority key ({key} -> {r1b_alias[fam][key]}); mapped via "
                "legacy_aliases so the widening claim is recognised (fail-closed still applies to the strict reading)"
            )
        else:
            decision = "excluded"
            reason = _excluded_reason(fam, key, det)
        decision_rows.append([fam, key, n, det, decision, reason])
        seen.add((fam, key))

    # added keys that did not show up in the R1 scan (new families / new patterns)
    for fam, keys in r1b_na.items():
        for key in keys:
            if key in p1_na.get(fam, []) or (fam, key) in seen:
                continue
            decision_rows.append([fam, key, 0, "new_family_key", "added_non_authority",
                                  _ADDED_RATIONALE.get(key, "documented metadata key (R1b review)")])
            seen.add((fam, key))
    for fam, mapping in r1b_alias.items():
        if fam not in phase1["legacy_aliases"]:
            for key, target in mapping.items():
                if (fam, key) in seen:
                    continue
                decision_rows.append([fam, key, 0, "new_family_key", "alias_authority_key",
                                      f"spelling variant of an authority key ({key} -> {target})"])

    decision_rows.sort(key=lambda r: (r[4], r[0], -r[2], r[1]))
    with open(out / "non_authority_key_decisions.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["artifact_kind", "key", "r1_schema_reject_count", "detail", "r1b_decision", "rationale"])
        w.writerows(decision_rows)

    counts = collections.Counter(r[4] for r in decision_rows)
    print(json.dumps({
        "keys_reviewed": len(decision_rows),
        "decisions": dict(counts),
        "r1_schema_reject_keys": len(key_by_kind),
        "r1_schema_reject_rows": sum(key_by_kind.values()),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
