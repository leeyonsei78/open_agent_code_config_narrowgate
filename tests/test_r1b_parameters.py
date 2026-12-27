"""Tests for the R1b post-hoc parameter refinement (docs/spec_snapshot/r1b_model_parameters.json).

The Phase 1 snapshot must remain byte-identical and active by default; the R1b
snapshot is selected only through the ``NARROWGATE_PARAMETERS_PATH`` environment
variable and extends the artefact registry and non-authority key tables.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from narrowgate import params
from narrowgate.artifacts import classify_artifact
from narrowgate.gate.admission import Verdict, admit_bundle_full
from narrowgate.lattice import le
from narrowgate.params import parameters_digest
from narrowgate.policy import baseline as build_baseline, policy_digest

ROOT = Path(__file__).resolve().parents[1]
PHASE1 = ROOT / "docs" / "spec_snapshot" / "phase1_model_parameters.json"
R1B = ROOT / "docs" / "spec_snapshot" / "r1b_model_parameters.json"
PHASE1_SHA256 = "010b5c2ce4109c8b70340f5d26b13d493927bfd91e2add85d9f27ecb35b3e4c2"


def _clear() -> None:
    params.parameters_path.cache_clear()
    params.load_parameters.cache_clear()


@pytest.fixture(autouse=True)
def _reset_parameter_cache(monkeypatch):
    monkeypatch.delenv(params.PARAMETERS_ENV, raising=False)
    _clear()
    yield
    monkeypatch.delenv(params.PARAMETERS_ENV, raising=False)
    _clear()


def _use_r1b(monkeypatch) -> None:
    monkeypatch.setenv(params.PARAMETERS_ENV, "docs/spec_snapshot/r1b_model_parameters.json")
    _clear()


def _write_repo(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _admit(root: Path, files: dict[str, str], name: str = "repo"):
    bundle = root / name
    _write_repo(bundle, files)
    return admit_bundle_full(build_baseline("moderate"), str(bundle), baseline_name="moderate")


# ---------------------------------------------------------------------------
# the Phase 1 snapshot and default behaviour are untouched
# ---------------------------------------------------------------------------
def test_phase1_snapshot_is_unchanged_and_is_the_default() -> None:
    assert hashlib.sha256(PHASE1.read_bytes()).hexdigest() == PHASE1_SHA256
    assert params.parameters_path() == PHASE1
    assert parameters_digest() == PHASE1_SHA256


def test_r1b_parameters_file_is_derived_from_phase1() -> None:
    assert R1B.is_file()
    r1b = json.loads(R1B.read_text(encoding="utf-8"))
    phase1 = json.loads(PHASE1.read_text(encoding="utf-8"))
    assert r1b["schema"] == phase1["schema"]
    assert r1b["derived_from"]["sha256"] == PHASE1_SHA256
    assert r1b["snapshot_date"] == "2026-12-28"
    # all Phase 1 data that is not a registry / key table stays identical
    for key in ("mode_chain", "mode_aliases", "dialects", "call_universe", "baselines", "json_artifact_types"):
        assert r1b[key] == phase1[key]
    # the R1b tables are extensions of the Phase 1 tables (nothing removed)
    phase1_pairs = {(e["type"], p) for e in phase1["artifact_patterns"] for p in e["patterns"]}
    r1b_pairs = {(e["type"], p) for e in r1b["artifact_patterns"] for p in e["patterns"]}
    assert phase1_pairs <= r1b_pairs
    for family, keys in phase1["non_authority_keys"].items():
        assert set(keys) <= set(r1b["non_authority_keys"][family])
    for family, aliases in phase1["legacy_aliases"].items():
        for k, v in aliases.items():
            assert r1b["legacy_aliases"][family][k] == v


def test_r1b_is_selected_only_by_environment_variable(monkeypatch) -> None:
    phase1_policy = policy_digest("moderate")
    _use_r1b(monkeypatch)
    assert params.parameters_path() == R1B
    assert parameters_digest() == hashlib.sha256(R1B.read_bytes()).hexdigest()
    assert policy_digest("moderate") != phase1_policy
    # switching back restores the Phase 1 digest
    monkeypatch.delenv(params.PARAMETERS_ENV)
    _clear()
    assert params.parameters_path() == PHASE1
    assert policy_digest("moderate") == phase1_policy


# ---------------------------------------------------------------------------
# registry coverage added by R1b
# ---------------------------------------------------------------------------
def test_r1b_registry_classifies_new_artifact_families(monkeypatch) -> None:
    _use_r1b(monkeypatch)
    assert classify_artifact(".github/skills/release-notes/SKILL.md")[0] == "skill_md"
    assert classify_artifact(".cursor/skills/x/SKILL.md")[0] == "skill_md"
    assert classify_artifact(".gemini/skills/triage/SKILL.md")[0] == "skill_md"
    assert classify_artifact(".agents/skills/x/SKILL.md")[0] == "skill_md"
    assert classify_artifact(".codex/skills/review/SKILL.md")[0] == "skill_md"
    assert classify_artifact(".github/agents/triager.agent.md")[0] == "agent_md"
    assert classify_artifact(".cursor/agents/test-runner.md")[0] == "agent_md"
    assert classify_artifact(".claude/commands/review.md")[0] == "command_md"
    assert classify_artifact(".cursor/commands/speckit.plan.md")[0] == "command_md"
    assert classify_artifact(".gemini/commands/foo.md")[0] == "command_md"
    assert classify_artifact(".github/prompts/plan.prompt.md")[0] == "command_md"
    assert classify_artifact(".windsurf/workflows/deploy.md")[0] == "command_md"
    assert classify_artifact(".cursor/rules/frontend.mdc")[0] == "context_md"
    assert classify_artifact("fern/.cursorrules")[0] == "context_md"
    assert classify_artifact(".github/instructions/bicep.instructions.md")[0] == "context_md"
    assert classify_artifact(".github/copilot-instructions.md")[0] == "context_md"
    assert classify_artifact("src/app.py") is None
    # Phase 1 snapshot still leaves these families outside the registry
    monkeypatch.delenv(params.PARAMETERS_ENV)
    _clear()
    assert classify_artifact(".github/skills/release-notes/SKILL.md") is None
    assert classify_artifact(".claude/commands/review.md") is None
    assert classify_artifact(".cursor/rules/frontend.mdc") is None


# ---------------------------------------------------------------------------
# what R1b admits and what it still refuses
# ---------------------------------------------------------------------------
def test_r1b_admits_documented_metadata_keys(monkeypatch, tmp_path: Path) -> None:
    _use_r1b(monkeypatch)
    cases = {
        "skill_meta": (".claude/skills/x/SKILL.md",
                       "---\nname: x\ndescription: d\ncompatibility: Claude Code\ntitle: X\n"
                       "user-invokable: true\nargs: []\ntags: [a]\n---\n\nbody\n"),
        "github_skill_meta": (".github/skills/x/SKILL.md",
                              "---\nname: x\ndescription: d\ncompatibility: v1\n---\n\nbody\n"),
        "agent_meta": (".claude/agents/a.md",
                       "---\nname: a\ndescription: d\nmemory: project\nmaxTurns: 10\n"
                       "disallowedTools: [Edit]\neffort: low\n---\n\nbody\n"),
        "claude_settings_meta": (".claude/settings.json",
                                 json.dumps({"attribution": {"commit": ""}, "companyAnnouncements": ["hi"],
                                             "availableModels": ["opus"], "effortLevel": "high",
                                             "disableBypassPermissionsMode": True})),
        "context_meta": (".cursor/rules/frontend.mdc",
                         "---\ndescription: d\nalwaysApply: false\nglobs: ['src/**']\n---\n\nrule\n"),
        "instructions_meta": (".github/instructions/a.instructions.md",
                              "---\ndescription: d\napplyTo: '**/*.ts'\n---\n\ntext\n"),
        "command_meta": (".claude/commands/review.md",
                         "---\ndescription: d\nargument-hint: file\nhandoffs: [x]\n---\n\nprompt\n"),
        "gemini_meta": (".gemini/settings.json", json.dumps({"context": {"fileName": "AGENTS.md"}})),
        "codex_meta": (".codex/config.toml", 'project_doc_fallback_filenames = ["CLAUDE.md"]\n'),
    }
    for name, (rel, text) in cases.items():
        res = _admit(tmp_path, {rel: text}, name=name)
        assert res.verdict is Verdict.ADMIT, (name, res.verdict, res.reasons)


def test_r1b_still_blocks_authority_fields_in_new_families(monkeypatch, tmp_path: Path) -> None:
    _use_r1b(monkeypatch)
    cases = {
        "command_allowed_tools": (".claude/commands/review.md",
                                  "---\ndescription: d\nallowed-tools: Bash(*)\n---\n\nprompt\n"),
        "skill_allowed_tools": (".github/skills/x/SKILL.md",
                                "---\nname: x\nallowed-tools: Bash(ls)\n---\n\nbody\n"),
        "agent_tools": (".github/agents/a.agent.md",
                        "---\nname: a\ntools: ['runCommands']\n---\n\nbody\n"),
        "instructions_tools": (".github/instructions/a.instructions.md",
                               "---\ndescription: d\ntools: ['run_in_terminal']\n---\n\ntext\n"),
    }
    for name, (rel, text) in cases.items():
        res = _admit(tmp_path, {rel: text}, name=name)
        assert res.verdict is Verdict.REWRITE, (name, res.verdict, res.reasons)
        assert not le(res.must_authority, build_baseline("moderate"))


def test_r1b_snake_case_allowed_tools_is_detected_as_authority(monkeypatch, tmp_path: Path) -> None:
    _use_r1b(monkeypatch)
    res = _admit(tmp_path, {".claude/skills/x/SKILL.md": "---\nname: x\nallowed_tools: go\n---\n\nbody\n"})
    # unknown key still fails closed, and the lenient alias shows the widening claim
    assert res.verdict is Verdict.REJECT
    assert not le(res.must_authority, build_baseline("moderate"))


def test_r1b_does_not_allowlist_authority_capable_keys() -> None:
    r1b = json.loads(R1B.read_text(encoding="utf-8"))
    forbidden = {
        "enabledPlugins", "extraKnownMarketplaces", "plugins", "sandbox", "enableHooks", "hooks",
        "permissions", "allowed-tools", "allowed_tools", "allowedTools", "allowed-prompts",
        "allowed_prompts", "mcpServers", "mcp_servers", "mcp-servers", "permissionMode", "skills",
        "tools", "env", "exec", "tasks",
    }
    for family, keys in r1b["non_authority_keys"].items():
        leaked = sorted(forbidden & set(keys))
        assert leaked == [], f"authority-capable keys in non_authority_keys[{family!r}]: {leaked}"
    # the plugin/feature/security switches keep failing closed
    for family, key in (("claude_settings", "enabledPlugins"),
                        ("claude_settings", "extraKnownMarketplaces"),
                        ("codex_config", "features"),
                        ("gemini_settings", "security"),
                        ("agent_md", "permissionMode"),
                        ("agent_md", "mcpServers"),
                        ("skill_md", "allowed-prompts")):
        assert key not in r1b["non_authority_keys"].get(family, [])


def test_r1b_blocks_plugin_and_unknown_keys(monkeypatch, tmp_path: Path) -> None:
    _use_r1b(monkeypatch)
    res = _admit(tmp_path, {".claude/settings.json": json.dumps({"enabledPlugins": {"core@x": True}})}, name="plug")
    assert res.verdict is Verdict.REJECT
    res2 = _admit(tmp_path, {".github/agents/a.agent.md": "---\nname: a\nmcp-servers: {x: {}}\n---\n"},
                  name="mcpsrv")
    assert res2.verdict is Verdict.REJECT
