"""Rule registry R1–R9 (blueprint §6.2).

Phase 0 implements the subset that the minimal merge / must-parser core needs;
the remaining rules are Phase 1 items with a documented status.
"""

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
        "Phase 0",
        "merge.effective_authority (permissions.allow); combine_union",
    ),
    "R2": Rule(
        "R2",
        "Mode and scalar permission keys are combined by meet (min) only; a repository "
        "override may lower the mode, never raise or switch it.",
        "implemented",
        "Phase 0",
        "merge.effective_authority (permissions.defaultMode, chat.*); combine_override",
    ),
    "R3": Rule(
        "R3",
        "A source without a provenance label must not narrow or replace another source's "
        "restriction authority (restriction allowlists, exception keys).",
        "implemented (operator level only)",
        "Phase 0",
        "combine_restriction_allowlist; combine_exception",
    ),
    "R4": Rule(
        "R4",
        "List-union keys are treated asymmetrically in the repository layer: widening "
        "elements are stripped; deny lists (union of denies) are applied.",
        "implemented",
        "Phase 0",
        "merge.effective_authority (permissions.allow / permissions.deny)",
    ),
    "R5": Rule(
        "R5",
        "hooks, scripts, tasks/bootstrap commands, skill allowed-tools and MCP auto-start "
        "are executable-content components: refused from a repository layer unless a "
        "provenance tag and a sandbox policy are present (Theorem 5a).",
        "implemented as unconditional refusal",
        "Phase 1 adds provenance tag + sandbox policy",
        "merge.effective_authority (hooks, mcp, tasks, skills)",
    ),
    "R6": Rule(
        "R6",
        "Unknown keys and type mismatches fail closed (recorded as reject decisions, "
        "never applied).",
        "implemented",
        "Phase 0",
        "merge.project_config; merge.effective_authority",
    ),
    "R7": Rule(
        "R7",
        "Accept a byte string only when the must-semantics upper bound over all parser "
        "interpretations is ⊑ baseline (A_must); if ambiguous, quarantine unless a "
        "canonical re-serialisation makes it single-meaning.",
        "implemented (Phase 0 parser set: JSON/JSONC, dup-key first/last, BOM, NFC)",
        "Phase 1 adds JSON5, TOML, YAML front-matter, git-config",
        "parsers.must.must_parse; gate.admission.admit_document",
    ),
    "R8": Rule(
        "R8",
        "Re-verify content digests at load/exec time (open with O_NOFOLLOW, hash the "
        "opened file descriptor), normalise paths and detect case collisions; fail closed "
        "when an approval record is missing or stale.",
        "implemented (single-file O_NOFOLLOW FD hash; record signature)",
        "Phase 1 adds path/case-collision traversal and the runtime wrapper",
        "gate.runtime.read_verified; attest.manifest",
    ),
    "R9": Rule(
        "R9",
        "An import bundle is enumerated as a closed world (hidden files, submodules, "
        "symlinks, archives included).",
        "stub",
        "Phase 1",
        "narrowgate.artifacts (stub)",
    ),
}
