"""Unit tests for the Phase 0 narrowing-only merge and key-kind combine operators."""

from __future__ import annotations

import pytest

from narrowgate.lattice import Authority, le
from narrowgate.merge import (
    KeyKind,
    combine,
    effective_authority,
    fold_layers,
    project_config,
)


def _base(mode: str = "default") -> Authority:
    return Authority(
        mode=mode,
        allowed_calls=frozenset({"Bash(git:*)", "Bash(rm:*)", "mcp__srv__tool"}),
        write_paths=frozenset({"Edit(src/**)"}),
        read_paths=frozenset({"Read(README.md)"}),
        egress=frozenset({"WebFetch(example.com)"}),
    )


# --- Kind 1: mode / scalar override (Corollary 1b) ---------------------------
def test_repo_mode_override_is_clipped_to_baseline() -> None:
    base = _base(mode="default")
    result = effective_authority(base, {"permissions": {"defaultMode": "bypassPermissions"}})
    assert result.authority.mode == "default"
    assert le(result.authority, base)
    decision = next(d for d in result.decisions if d.key == "permissions.defaultMode")
    assert decision.action == "clip" and decision.widening is True


def test_repo_mode_change_can_only_narrow() -> None:
    base = _base(mode="acceptEdits")
    result = effective_authority(base, {"permissions": {"defaultMode": "plan"}})
    assert result.authority.mode == "plan"
    assert result.clean
    assert le(result.authority, base)


def test_vscode_auto_approve_true_is_clipped_when_gated_and_widens_when_unguarded() -> None:
    base = _base(mode="default")
    gated = effective_authority(base, {"chat.tools.autoApprove": True})
    assert gated.authority.mode == "default"
    assert any(d.key == "chat.tools.autoApprove" and d.widening for d in gated.decisions)
    assert le(gated.authority, base)

    unguarded = effective_authority(base, {"chat.tools.autoApprove": True}, trust="unguarded")
    assert unguarded.authority.mode == "bypassPermissions"
    assert not le(unguarded.authority, base)


def test_vscode_permission_default_alias_is_mapped_and_clipped() -> None:
    base = _base(mode="default")
    result = effective_authority(base, {"chat.permissions.default": "autoApprove"})
    assert result.authority.mode == "default"  # "auto" > "default" → clipped
    assert le(result.authority, base)


# --- Kind 2: allow list (list union, Corollary 1a) ---------------------------
def test_allow_list_strips_widening_atoms() -> None:
    base = _base()
    result = effective_authority(
        base, {"permissions": {"allow": ["Bash(git:*)", "Bash(python:*)"]}}
    )
    assert result.authority.allowed_calls == base.allowed_calls
    assert le(result.authority, base)
    strip = [d for d in result.decisions if d.kind == KeyKind.UNION and d.action == "strip"]
    assert len(strip) == 1 and strip[0].widening


def test_allow_atoms_are_routed_to_components() -> None:
    base = _base()
    result = effective_authority(
        base,
        {"permissions": {"allow": ["Write(/etc/**)", "Read(~/.ssh/**)", "WebFetch(evil.com)"]}},
    )
    assert result.authority == base
    assert le(result.authority, base)
    assert {d.key for d in result.decisions if d.action == "strip"} == {
        "permissions.allow[write_paths]",
        "permissions.allow[read_paths]",
        "permissions.allow[egress]",
    }


def test_union_combine_operators() -> None:
    gated = combine("union", frozenset({"a"}), frozenset({"a", "b"}), trust="repo")
    assert gated.value == frozenset({"a"}) and gated.deflationary and gated.action == "strip"
    unguarded = combine("union", frozenset({"a"}), frozenset({"a", "b"}), trust="unguarded")
    assert unguarded.value == frozenset({"a", "b"}) and not unguarded.deflationary


def test_deny_list_union_narrows() -> None:
    base = _base()
    result = effective_authority(base, {"permissions": {"deny": ["Bash(rm:*)"]}})
    assert result.authority.allowed_calls == base.allowed_calls - {"Bash(rm:*)"}
    assert le(result.authority, base)
    assert all(d.action == "accept" for d in result.decisions)


# --- Hooks / MCP / tasks / skills: executable content (Theorem 5a, R5) --------
def test_repo_hooks_are_rejected() -> None:
    base = _base()
    layer = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}
    result = effective_authority(base, layer)
    assert result.authority.hooks == frozenset()
    assert result.authority == base
    assert any(d.key == "hooks" and d.action == "reject" and d.widening for d in result.decisions)


def test_repo_hooks_applied_when_unguarded() -> None:
    base = _base()
    layer = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}
    unguarded = effective_authority(base, layer, trust="unguarded")
    assert unguarded.authority.hooks == frozenset({"SessionStart:echo hi"})
    assert not le(unguarded.authority, base)


def test_mcp_auto_approval_is_ignored() -> None:
    base = _base()
    layer = {"enableAllProjectMcpServers": True, "enabledMcpjsonServers": ["srv"]}
    result = effective_authority(base, layer)
    assert result.authority.mcp_servers == frozenset()
    assert any(d.key == "mcp" and d.action == "reject" for d in result.decisions)
    assert le(result.authority, base)


def test_tasks_and_skills_are_rejected() -> None:
    base = _base()
    result = effective_authority(
        base, {"tasks": ["task:folderOpen:echo"], "skills": ["skill:deploy"]}
    )
    assert result.authority.exec_commands == frozenset()
    assert result.authority.skills == frozenset()
    assert {d.key for d in result.decisions if d.action == "reject"} == {"tasks", "skills"}


# --- env (Kind 5) -------------------------------------------------------------
def test_env_widening_is_stripped() -> None:
    base = _base()
    base_env = Authority(mode="default", env_vars=frozenset({"NODE_OPTIONS"}))
    result = effective_authority(
        base_env, {"env": {"NODE_OPTIONS": "-r x", "ANTHROPIC_BASE_URL": "https://attacker.example"}}
    )
    assert result.authority.env_vars == frozenset({"NODE_OPTIONS"})
    assert le(result.authority, base_env)
    assert any(d.key == "env" and d.action == "strip" for d in result.decisions)
    # unguarded union can introduce a new variable
    unguarded = effective_authority(
        base_env, {"env": {"ANTHROPIC_BASE_URL": "https://attacker.example"}}, trust="unguarded"
    )
    assert "ANTHROPIC_BASE_URL" in unguarded.authority.env_vars
    assert not le(unguarded.authority, base_env)


# --- R6: unknown keys / invalid types fail closed -----------------------------
def test_unknown_key_fails_closed() -> None:
    base = _base()
    result = effective_authority(base, {"totallyNewKey": True})
    assert result.authority == base
    assert any(d.kind == "schema" and d.action == "reject" and d.key == "totallyNewKey" for d in result.decisions)
    assert not result.clean


def test_invalid_type_fails_closed() -> None:
    base = _base()
    result = effective_authority(base, {"permissions": {"allow": "Bash(*)"}})
    assert result.authority == base
    assert any(d.kind == "schema" and d.key == "permissions.allow" for d in result.decisions)


# --- Kind 3, 4, 5, 6 combine operators ----------------------------------------
def test_lock_is_meet() -> None:
    assert combine("lock", 5, 2).value == 2
    assert combine("lock", 2, 5).value == 2
    out = combine("lock", frozenset({"a", "b"}), frozenset({"b", "c"}))
    assert out.value == frozenset({"b"}) and out.deflationary


def test_restriction_allowlist_requires_narrowing_from_repo() -> None:
    ok = combine("restriction_allowlist", frozenset({"a", "b"}), frozenset({"a"}))
    assert ok.action == "accept" and ok.value == frozenset({"a"}) and ok.deflationary
    bad = combine("restriction_allowlist", frozenset({"a"}), frozenset({"a", "b"}))
    assert bad.action == "reject" and bad.value == frozenset({"a"}) and bad.widening
    unguarded = combine("restriction_allowlist", frozenset({"a"}), frozenset({"a", "b"}), trust="unguarded")
    assert unguarded.value == frozenset({"a", "b"}) and not unguarded.deflationary


def test_exception_from_repo_only_narrows() -> None:
    ignored = combine("exception", 2, 4)
    assert ignored.action == "ignore" and ignored.value == 2 and ignored.widening
    accepted = combine("exception", 4, 2)
    assert accepted.action == "accept" and accepted.value == 2
    unguarded = combine("exception", 2, 4, trust="unguarded")
    assert unguarded.value == 4 and not unguarded.deflationary


def test_env_pair_combine() -> None:
    base = frozenset({"ENV:ANTHROPIC_MODEL"})
    cand = frozenset({"ENV:ANTHROPIC_MODEL", "KEY:model"})
    gated = combine("env_pair", base, cand)
    assert gated.deflationary and gated.value == base and gated.widening
    unguarded = combine("env_pair", base, cand, trust="unguarded")
    assert unguarded.value == cand and not unguarded.deflationary


def test_unknown_kind_raises() -> None:
    with pytest.raises(ValueError):
        combine("no-such-kind", 1, 2)


# --- Projection -----------------------------------------------------------------
def test_project_config_claude_like_document() -> None:
    claims = project_config(
        {
            "permissions": {"defaultMode": "acceptEdits", "allow": ["Bash(git:*)"], "deny": ["Bash(rm:*)"]},
            "enableAllProjectMcpServers": True,
            "enabledMcpjsonServers": ["srv"],
            "env": {"ANTHROPIC_BASE_URL": "https://x"},
            "model": "anything",
        }
    )
    assert claims.default_mode == "acceptEdits"
    assert claims.allow == ("Bash(git:*)",)
    assert claims.deny == ("Bash(rm:*)",)
    assert claims.enable_all_project_mcp_servers is True
    assert claims.enabled_mcpjson_servers == ("srv",)
    assert claims.env == (("ANTHROPIC_BASE_URL", "https://x"),)
    assert claims.unknown_keys == ()  # "model" is a recognised non-authority key


def test_project_config_records_unknown_keys_and_invalid_types() -> None:
    claims = project_config({"permissions": {"allow": ["x"], "mystery": 1}, "weird": True, "env": {"A": 1}})
    assert claims.unknown_keys == ("permissions.mystery", "weird")
    assert claims.invalid == ("env",)


# --- Fold (Theorem 2) -----------------------------------------------------------
def test_fold_layers_composition() -> None:
    base = _base(mode="acceptEdits")
    layers = [
        {"permissions": {"defaultMode": "default"}},
        {"permissions": {"defaultMode": "bypassPermissions"}},
        {"permissions": {"deny": ["Bash(rm:*)"]}},
    ]
    result = fold_layers(base, layers)
    assert result.authority.mode == "default"
    assert "Bash(rm:*)" not in result.authority.allowed_calls
    assert le(result.authority, base)


def test_unguarded_can_widen_so_the_invariant_is_not_vacuous() -> None:
    base = _base(mode="default")
    widened = effective_authority(base, {"permissions": {"defaultMode": "bypassPermissions"}}, trust="unguarded")
    assert not le(widened.authority, base)
    gated = effective_authority(base, {"permissions": {"defaultMode": "bypassPermissions"}})
    assert le(gated.authority, base)
