"""Rule registry R1–R9 (blueprint §6.2) — Phase 1: all rules implemented."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    statement: str
    status: str
    phase: str
    where: str = ""


RULES: dict[str, Rule] = {
    "R1": Rule(
        "R1",
        "Repository-layer allow-list keys are intersected with / ignored against the baseline; "
        "list union from a repository layer never adds an atom.",
        "implemented",
        "Phase 1",
        "merge.effective_authority (permissions.allow / denominator); merge.combine_union",
    ),
    "R2": Rule(
        "R2",
        "Mode and scalar permission keys are combined by meet (min) only; a repository "
        "override may lower the mode, never raise or switch it.",
        "implemented",
        "Phase 1",
        "merge.effective_authority (permissions.defaultMode, chat.*, codex approval_policy/sandbox_mode); merge.combine_override",
    ),
    "R3": Rule(
        "R3",
        "A source without a provenance label must not narrow or replace another source's "
        "restriction authority (restriction allowlists, exception keys).",
        "implemented",
        "Phase 1",
        "merge.effective_authority (restriction); merge.combine_restriction_allowlist; merge.combine_exception",
    ),
    "R4": Rule(
        "R4",
        "List-union keys are treated asymmetrically in the repository layer: widening "
        "elements are stripped; deny lists (union of denies) are applied.",
        "implemented",
        "Phase 1",
        "merge.effective_authority (permissions.allow / permissions.deny, egress, env)",
    ),
    "R5": Rule(
        "R5",
        "hooks, scripts, tasks/bootstrap commands, skill allowed-tools, exec-producing keys and "
        "MCP auto-start are executable-content components: refused from a repository layer "
        "unless provenance-tagged and sandboxed (operator-approved baseline atom only).",
        "implemented (operator-approved baseline atoms accepted; everything else refused)",
        "Phase 1",
        "merge.effective_authority (_execution_component: hooks, tasks, exec, mcp, skills)",
    ),
    "R6": Rule(
        "R6",
        "Unknown keys and type mismatches fail closed (recorded as reject decisions, "
        "never applied); documented non-authority keys are ignored.",
        "implemented",
        "Phase 1",
        "merge.project_artifact; gate.admission.admit_bundle_full (schema rejects → REJECT)",
    ),
    "R7": Rule(
        "R7",
        "Accept a byte string only when the must-semantics upper bound over all parser "
        "interpretations is ⊑ baseline (A_must); if ambiguous, quarantine unless a "
        "canonical re-serialisation makes it single-meaning.",
        "implemented (JSON/JSONC/JSON5, dup-key first/last, UTF-8/UTF-8-BOM/UTF-16-BOM, Unicode-normalising, lenient-schema, TOML, YAML front-matter, git-config)",
        "Phase 1",
        "parsers.dialects.must_parse_artifact; gate.admission.admit_bundle_full",
    ),
    "R8": Rule(
        "R8",
        "Re-verify content digests at load/exec time (open with O_NOFOLLOW, hash the "
        "opened file descriptor), normalise paths and detect case collisions; fail closed "
        "when an approval record is missing, expired or stale.",
        "implemented (O_NOFOLLOW FD hash; bundle digest + artefact list re-verification; symlink/path-escape/hardlink/case-collision checks; expiry)",
        "Phase 1",
        "artifacts.enumerate_bundle; gate.runtime.read_verified / verify_bundle_at_load; attest.manifest",
    ),
    "R9": Rule(
        "R9",
        "An import bundle is enumerated as a closed world (hidden files, submodules, "
        "symlinks, nested repositories and archives included).",
        "implemented",
        "Phase 1",
        "artifacts.enumerate_bundle (symlinks, hardlinks, archives incl. nested, path escape, case collisions, nested .git)",
    ),
}
