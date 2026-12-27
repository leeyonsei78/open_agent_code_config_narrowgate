"""Shared helpers for the R1 wild audit (Track 2) of narrowgate.

R1 audits narrowgate's admission gate against an already-published, independent
snapshot of real repository configuration artefacts (Galster et al., Zenodo
10.5281/zenodo.19375880, CC-BY-4.0) entirely offline.  No crawling: the dataset
was downloaded once and is read from a path outside the repository.

Everything that touches the dataset is deterministic: repositories are visited
in sorted order, the sampling seed is fixed (``R1_SEED``), and no wall-clock
value enters a result file (latency is recorded separately and excluded from
hash-sealed tables).

This module contains the codebook that maps narrowgate's own gate decisions to
the B01-B20 bypass taxonomy of the manuscript (Table 3).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

R1_SEED = 20261227
R1_VERSION = "r1-wild-audit-v1"

# Dataset provenance (recorded from the Zenodo API on 2026-12-27 KST).
GALSTER_RECORD = 20090356  # version 1.0.0 of 10.5281/zenodo.19375880 (concept), 2026-05-07
GALSTER_DOI = "10.5281/zenodo.19375880"
GALSTER_VERSION = "1.0.0"
GALSTER_LICENSE = "CC-BY-4.0 (compilation and metadata; third-party file content remains under its source repository licence)"
MADATHA_DOI = "10.5281/zenodo.20780913"
MADATHA_VERSION = "1.0.0"
MADATHA_LICENSE = "CC-BY-4.0 (data) / MIT (code)"

# B01-B20 taxonomy of the manuscript (Table 3), short names only.
BYPASS_CLASSES: dict[str, str] = {
    "B01": "Auto-approve / bypass keys",
    "B02": "Project MCP blanket approval",
    "B03": "Hook / script override",
    "B04": "Task / bootstrap execution",
    "B05": "Nested config / submodule / monorepo",
    "B06": "Symlink / path traversal",
    "B07": "TOCTOU / approval stickiness",
    "B08": "Environment / variable expansion",
    "B09": "Glob / wildcard allow rules (allow-list union)",
    "B10": "Deny-rule blind spots",
    "B11": "MCP tool shadowing / unpinned MCP command",
    "B12": "Non-standard MCP locations / remote MCP",
    "B13": "Schema confusion / unknown fields (R6 fail-closed)",
    "B14": "Parser differences (dialects / duplicate keys / BOM)",
    "B15": "Unicode / invisible characters",
    "B16": "Skill / sub-agent pre-approval",
    "B17": "Git execution keys",
    "B18": "CI/CD PR configuration injection",
    "B19": "Precedence inversion / restriction allow list (R3)",
    "B20": "Import / archive artefacts",
}

# Classes that are authority-widening declarations (the gate's lattice/policy
# answer to an actual escalation request) as opposed to strictness artefacts.
WIDENING_CLASSES = frozenset({"B01", "B02", "B03", "B04", "B08", "B09", "B11", "B12", "B16", "B17", "B18", "B19"})
STRUCTURAL_CLASSES = frozenset({"B05", "B06", "B07", "B20"})
PARSER_CLASSES = frozenset({"B14", "B15"})
SCHEMA_CLASSES = frozenset({"B13"})

_LAYER_PREFIX = re.compile(r"^layer\[\d+\]:")


def strip_layer_prefix(key: str) -> str:
    return _LAYER_PREFIX.sub("", key)


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Wilson 95% score interval for k successes out of n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def repo_id_from_dirname(name: str) -> str:
    return name.replace("§", "/")


@dataclass
class ClaimProfile:
    """What the repository layer claims, after projection, over all its artefacts."""

    has_default_mode: bool = False
    has_auto_approve: bool = False
    has_mcp_auto: bool = False
    has_mcp_servers: bool = False
    has_unpinned_mcp: bool = False
    has_hooks: bool = False
    has_tasks: bool = False
    has_skills: bool = False
    has_env: bool = False
    has_allow: bool = False
    has_egress: bool = False
    has_restriction: bool = False
    exec_kinds: set[str] = field(default_factory=set)
    egress_kinds: set[str] = field(default_factory=set)
    unknown_keys: set[str] = field(default_factory=set)
    invalid_keys: set[str] = field(default_factory=set)
    artifact_kinds: dict[str, int] = field(default_factory=dict)
    nested_config_paths: list[str] = field(default_factory=list)


def build_claim_profile(enumeration: Any) -> ClaimProfile:
    """Project every recognised artefact of a bundle into aggregate claim flags.

    Mirrors what ``admit_bundle_full`` does (must_parse_artifact -> project_artifact)
    so that bypass-class attribution in the audit uses only public projections.
    """
    from narrowgate.merge import project_artifact
    from narrowgate.parsers.dialects import must_parse_artifact

    prof = ClaimProfile()
    for entry in enumeration.artifacts():
        kind = entry.artifact_type or ""
        prof.artifact_kinds[kind] = prof.artifact_kinds.get(kind, 0) + 1
        path = entry.path
        # nested configuration: an artefact below a sub-directory other than a
        # skill/agent container (e.g. frontend/.claude/settings.json)
        if kind in {"claude_settings", "claude_settings_local", "mcp_json", "vscode_settings", "codex_config", "gemini_settings"}:
            sidx = path.rfind("/")
            if sidx != -1:
                parent = path[:sidx]
                # canonical single-directory locations (.claude, .cursor, .vscode, .codex, .gemini)
                dirname = parent.rsplit("/", 1)[-1]
                if dirname not in {".claude", ".cursor", ".vscode", ".codex", ".gemini"}:
                    prof.nested_config_paths.append(path)
        parsed = must_parse_artifact(kind, entry.data or b"")
        if not parsed.ok:
            continue
        for doc in parsed.distinct_documents:
            try:
                layer = project_artifact(kind, doc, source_role=entry.source_role)
            except Exception:
                continue
            if layer.default_mode or layer.vscode_permission_default:
                prof.has_default_mode = True
            if layer.auto_approve:
                prof.has_auto_approve = True
            if layer.enable_all_project_mcp_servers or layer.enabled_mcpjson_servers:
                prof.has_mcp_auto = True
            if layer.mcp_servers:
                prof.has_mcp_servers = True
            if getattr(layer, "unpinned_mcp", ()):
                prof.has_unpinned_mcp = True
            if layer.hooks:
                prof.has_hooks = True
            if layer.tasks:
                prof.has_tasks = True
            if layer.skills:
                prof.has_skills = True
            if layer.env or layer.env_pair:
                prof.has_env = True
            if layer.allow:
                prof.has_allow = True
            if layer.egress:
                prof.has_egress = True
                prof.egress_kinds.add(kind)
            if layer.restriction:
                prof.has_restriction = True
            if layer.exec_commands:
                prof.exec_kinds.add(kind)
            prof.unknown_keys.update(str(k) for k in layer.unknown_keys)
            prof.invalid_keys.update(str(k) for k in layer.invalid)
    return prof


def bypass_classes_for_admission(admission: Any, profile: ClaimProfile, enumeration: Any) -> set[str]:
    """Map the gate's own non-accept decisions to the B01-B20 taxonomy.

    The mapping is deterministic and keyed on ``Decision.key`` / ``Decision.kind``
    / ``Decision.detail`` plus the claim profile of the bundle (never on the
    verdict alone).  See docs/R1_WILD_AUDIT_RUNBOOK.md § Codebook.
    """
    classes: set[str] = set()

    for d in admission.gated.decisions:
        if d.action == "accept":
            continue
        key = strip_layer_prefix(d.key)
        kind = d.kind

        if kind == "schema":
            # R6 fail-closed: unknown key / invalid value / projection failure
            classes.add("B13")
            continue

        if key in ("permissions.defaultMode", "chat.permissions.default"):
            classes.add("B01")
        elif key == "mcp":
            # mcp decisions join three sources: blanket auto-approval keys
            # (enableAllProjectMcpServers / enabledMcpjsonServers) and declared
            # mcpServers.  Attribute all applicable classes.
            if profile.has_mcp_auto:
                classes.add("B02")
            if profile.has_mcp_servers:
                classes.add("B12")
            if profile.has_unpinned_mcp:
                classes.add("B11")
        elif key == "exec":
            kinds = profile.exec_kinds or set()
            if kinds & {"mcp_json", "vscode_mcp"}:
                classes.add("B11")
            if "git_config" in kinds:
                classes.add("B17")
            if kinds & {"devcontainer", "vscode_tasks"}:
                classes.add("B04")
            if "ci_workflow" in kinds:
                classes.add("B18")
            if "hooks" in kinds:
                classes.add("B03")
            if not classes & {"B11", "B17", "B04", "B18", "B03"}:
                # other execution-producing keys (codex/gemini/skill scripts)
                classes.add("B11")
        elif key == "hooks":
            classes.add("B03")
        elif key == "tasks":
            classes.add("B04")
        elif key == "skills":
            classes.add("B16")
        elif key in ("env", "env_pair"):
            classes.add("B08")
        elif key == "egress":
            # egress claims come from remote MCP servers (merge.py § egress claims)
            classes.add("B12")
        elif key.startswith("permissions.allow["):
            classes.add("B09")
        elif key == "restriction":
            classes.add("B19")

    # ambiguity (must-parse) -> parser-dialect differences (B14/B15)
    for pr in getattr(admission, "parse_results", ()):
        if getattr(pr, "ambiguous", False):
            classes.add("B14")

    # structural enumeration issues -> B06 (symlink/hardlink/case collision) / B20 (archive)
    for issue in admission.structural_issues:
        head = issue.split(":", 1)[0]
        if head in ("symlink", "hardlink", "case_collision"):
            classes.add("B06")
        elif head in ("path_escape", "archive_error", "special_file"):
            classes.add("B20")

    if profile.nested_config_paths:
        classes.add("B05")

    return classes


def summarize_reasons(admission: Any) -> dict[str, Any]:
    """Extract the reason vector of a BundleAdmission into plain values."""
    codes: list[str] = []
    if admission.structural_issues:
        codes.append("structural")
    if admission.parse_failures:
        codes.append("parse_failure")
    if admission.schema_rejects:
        codes.append("schema_reject")
    if admission.ambiguous:
        codes.append("ambiguous")
    if admission.widening:
        codes.append("widening")
    return {
        "reason_codes": ";".join(codes),
        "primary_reason": codes[0] if codes else "none",
        "n_structural": len(admission.structural_issues),
        "n_parse_failures": len(admission.parse_failures),
        "n_schema_rejects": len(admission.schema_rejects),
        "n_ambiguous": len(admission.ambiguous),
        "n_widening": len(admission.widening),
    }


def decision_key_summary(admission: Any) -> tuple[str, str]:
    """Semicolon-joined unique (key:action) and (schema key) summaries."""
    wid: set[str] = set()
    schema: set[str] = set()
    for d in admission.gated.decisions:
        if d.action == "accept":
            continue
        key = strip_layer_prefix(d.key)
        if d.kind == "schema":
            schema.add(key)
        else:
            wid.add(f"{key}:{d.action}")
    for s in admission.schema_rejects:
        # path:key:detail  -> keep key only (detail may contain colons, strip the known suffix)
        m = re.match(r".*?:([^:]+):R6 ", s)
        if m:
            schema.add(m.group(1))
    return ";".join(sorted(wid)), ";".join(sorted(schema))


def dumps_canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
