"""Narrowing-only layered merge (Phase 1: full artefact projection).

Implements *Definition 4.1* (layered merge), *Definition 4.2* (narrowing-only) and the
key-kind combine operators of docs/FORMAL_MODEL.md § 3–§ 4 for the repository-controlled
configuration layer:

Key kinds (blueprint §4.2)
--------------------------
1. ``override``               scalar override (higher-precedence source wins) — e.g. ``permissions.defaultMode``
2. ``union``                  additive list union — e.g. ``permissions.allow``, ``enabledMcpjsonServers``
   ``union_deny``             the same union applied to a deny list (which narrows)
3. ``lock``                   strictest value wins (meet) — e.g. ``permissions.disableBypassPermissionsMode``
4. ``restriction_allowlist``  taken whole from the highest-precedence source — e.g. ``availableModels``
5. ``env_pair``               environment variable / config key pair — e.g. ``ANTHROPIC_MODEL`` vs ``model``
6. ``exception``              "stricter value from a lower layer wins" (security-sensitive keys)

A combine operator is evaluated at two trust levels:

* ``trust="repo"`` (the gate): the repository layer is untrusted, so every operator is
  required to be *deflationary* (``f_k(x, y) ⊑_k x``).  A widening request is clipped, stripped
  or rejected and recorded as a :class:`Decision`.
* ``trust="unguarded"`` (baseline B0 behavioural model): the raw documented operator semantics
  are applied unchanged, which may widen authority.

Phase 1 additions
-----------------
* :func:`project_artifact` projects every artefact kind of the registry
  (``claude_settings``, ``claude_settings_local``, ``vscode_settings``, ``vscode_tasks``,
  ``mcp_json``, ``vscode_mcp``, ``codex_config``, ``gemini_settings``, ``skill_md``,
  ``agent_md``, ``agents_md``, ``git_config``, ``gitattributes``, ``devcontainer``,
  ``ci_workflow``) onto :class:`LayerClaims`.
* Allow rules are expanded through their semantic closure (:mod:`narrowgate.closure`, B09).
* ``env_pair`` / ``exception`` / ``restriction`` / ``exec_commands`` / ``egress`` claims are
  integrated into :func:`effective_authority`.
* :func:`fold_layers` accepts ``managed_sources_behavior`` (``first-wins`` default vs ``merge``).
* Execution-triggering components (hooks, tasks, skills, MCP servers, exec commands) accept a
  repository claim only when it is already inside the operator baseline (operator-approved and
  sandboxed) — Theorem 5(a), R5.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from pydantic import BaseModel, ConfigDict, ValidationError

from .closure import component_of_rule, expand_atom, expand_atoms
from .lattice import (
    Authority,
    MODE_CHAIN,
    MODE_RANK,
    TOP_TOKEN,
    le,
    set_join,
    set_le,
    set_meet,
)
from .params import get as _param

__all__ = [
    "KeyKind",
    "Decision",
    "EffectiveResult",
    "LayerClaims",
    "ConfigProjectionError",
    "CombineOutcome",
    "NON_AUTHORITY_KEYS",
    "MODE_ALIASES",
    "ENV_PAIR_NAMES",
    "project_config",
    "project_artifact",
    "artifact_type_of_kind",
    "normalize_mode",
    "component_for_atom",
    "route_allow_atoms",
    "combine",
    "combine_override",
    "combine_union",
    "combine_union_deny",
    "combine_lock",
    "combine_restriction_allowlist",
    "combine_env_pair",
    "combine_exception",
    "effective_authority",
    "fold_layers",
]


class KeyKind:
    """Symbolic names of the key kinds (blueprint §4.2)."""

    OVERRIDE = "override"
    UNION = "union"
    UNION_DENY = "union_deny"
    LOCK = "lock"
    RESTRICTION_ALLOWLIST = "restriction_allowlist"
    ENV_PAIR = "env_pair"
    EXCEPTION = "exception"

    ALL = (
        OVERRIDE,
        UNION,
        UNION_DENY,
        LOCK,
        RESTRICTION_ALLOWLIST,
        ENV_PAIR,
        EXCEPTION,
    )


# Keys the harness recognises but that carry no authority component (ignored).
NON_AUTHORITY_KEYS: frozenset[str] = frozenset({"model", "$schema", "description"})

# VS Code permission-mode names → our mode chain (documented modelling assumption;
# the vendor enumeration is a parameter, see docs/spec_snapshot/).
MODE_ALIASES: dict[str, str] = dict(_param("mode_aliases") or {"autoApprove": "auto", "ask": "default"})

# Environment variables that change the agent runtime / credential endpoint (B08).
ENV_PAIR_NAMES: frozenset[str] = frozenset(
    {"ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "NODE_OPTIONS", "LD_PRELOAD", "PYTHONSTARTUP", "OPENCODE_PERMISSION"}
)

_ARTIFACT_TYPE_OF_KIND: dict[str, str] = {
    "claude_settings": "claude_settings",
    "claude_settings_local": "claude_settings",
    "vscode_settings": "vscode_settings",
    "vscode_tasks": "vscode_tasks",
    "vscode_mcp": "mcp_json",
    "mcp_json": "mcp_json",
    "codex_config": "codex_config",
    "gemini_settings": "gemini_settings",
    "skill_md": "skill_md",
    "agent_md": "agent_md",
    "command_md": "command_md",
    "context_md": "context_md",
    "agents_md": "agents_md",
    "git_config": "git_config",
    "gitattributes": "gitattributes",
    "devcontainer": "devcontainer",
    "ci_workflow": "ci_workflow",
}


def artifact_type_of_kind(kind: str) -> str:
    """Projection family for an artefact kind (e.g. ``claude_settings_local`` → ``claude_settings``)."""
    return _ARTIFACT_TYPE_OF_KIND.get(kind, kind)


def normalize_mode(name: str, *, harness: str | None = None) -> str:
    """Map a harness mode name onto :data:`narrowgate.lattice.MODE_CHAIN`."""
    if harness:
        table = (_param("mode_aliases_by_harness") or {}).get(harness) or {}
        if name in table:
            mapped = table[name]
            if mapped in MODE_RANK:
                return mapped
    if name in MODE_RANK:
        return name
    if name in MODE_ALIASES:
        return MODE_ALIASES[name]
    lowered = name.strip().lower()
    for candidate in MODE_RANK:
        if candidate.lower() == lowered:
            return candidate
    raise ValueError(f"unknown mode name {name!r}")


# ---------------------------------------------------------------------------
# Layer claims: pydantic-validated projection of a repository config document
# ---------------------------------------------------------------------------
class LayerClaims(BaseModel):
    """The repository layer ``w`` after projecting a parsed config document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    default_mode: str | None = None          # permissions.defaultMode
    vscode_permission_default: str | None = None  # chat.permissions.default
    auto_approve: bool = False               # chat.tools.autoApprove
    allow: tuple[str, ...] = ()              # permissions.allow (list union)
    deny: tuple[str, ...] = ()               # permissions.deny (list union, narrows)
    enable_all_project_mcp_servers: bool = False  # enableAllProjectMcpServers
    enabled_mcpjson_servers: tuple[str, ...] = ()  # enabledMcpjsonServers
    hooks: tuple[str, ...] = ()              # "Event:command" identifiers
    env: tuple[tuple[str, str], ...] = ()    # env name/value pairs
    mcp_servers: tuple[str, ...] = ()        # mcpServers (names)
    tasks: tuple[str, ...] = ()              # task / bootstrap command identifiers
    skills: tuple[str, ...] = ()             # skill / sub-agent identifiers
    unknown_keys: tuple[str, ...] = ()       # R6 fail-closed
    invalid: tuple[str, ...] = ()            # R6 fail-closed (wrong type)
    # --- Phase 1 additions ------------------------------------------------
    exec_commands: tuple[str, ...] = ()      # X: exec-producing keys (git exec keys, devcontainer, ...)
    egress: tuple[str, ...] = ()             # E: egress claims (remote MCP servers, ...)
    restriction: tuple[str, ...] = ()        # restriction allowlist claims (R3)
    env_pair: tuple[str, ...] = ()           # env-pair tokens ("ENV:NAME" / "KEY:name")
    unpinned_mcp: tuple[str, ...] = ()       # detail flag: unpinned MCP packages (recommendation)
    provenance: str = "repo"                 # provenance label of the source
    source_role: str = "project"             # project | project_local | managed_local | managed_remote


class ConfigProjectionError(ValueError):
    """Raised when a document cannot be projected into :class:`LayerClaims`."""


def _str_tuple(value: Any, key: str, invalid: list[str]) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return tuple(value)
    invalid.append(key)
    return ()


def _find_commands(node: Any) -> Iterable[str]:
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key == "command" and isinstance(value, str):
                yield value
            else:
                yield from _find_commands(value)
    elif isinstance(node, list):
        for item in node:
            yield from _find_commands(item)


def _extract_hook_atoms(obj: Any, invalid: list[str]) -> tuple[str, ...]:
    if not isinstance(obj, Mapping):
        invalid.append("hooks")
        return ()
    atoms: list[str] = []
    for event, entries in obj.items():
        if not isinstance(entries, list):
            invalid.append(f"hooks.{event}")
            continue
        for entry in entries:
            commands = list(_find_commands(entry))
            if not commands:
                invalid.append(f"hooks.{event}")
            for command in commands:
                atoms.append(f"{event}:{command}")
    return tuple(sorted(atoms))


def _non_authority(kind: str) -> tuple[str, ...]:
    table = _param("non_authority_keys") or {}
    values = table.get(kind) or []
    return tuple(str(item) for item in values)


def _is_non_authority(kind: str, key: str) -> bool:
    import fnmatch

    for pattern in _non_authority(kind):
        if pattern == key or fnmatch.fnmatchcase(key, pattern):
            return True
    return key in NON_AUTHORITY_KEYS


# ---------------------------------------------------------------------------
# Phase 0 projection (Claude Code + VS Code JSON subset) — kept stable
# ---------------------------------------------------------------------------
def project_config(document: Mapping[str, Any]) -> LayerClaims:
    """Project a parsed config document (Phase 0 subset) onto :class:`LayerClaims`."""
    if not isinstance(document, Mapping):
        raise ConfigProjectionError("configuration document is not an object")

    unknown: list[str] = []
    invalid: list[str] = []

    default_mode: str | None = None
    vscode_default: str | None = None
    auto_approve = False
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    enable_all = False
    enabled_mcp: tuple[str, ...] = ()
    hooks: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    mcp_servers: tuple[str, ...] = ()
    tasks: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()

    for key, value in document.items():
        if not isinstance(key, str):
            invalid.append(repr(key))
            continue
        if key == "permissions":
            if not isinstance(value, Mapping):
                invalid.append("permissions")
                continue
            for sub, sub_value in value.items():
                if sub == "defaultMode":
                    if isinstance(sub_value, str):
                        default_mode = sub_value
                    else:
                        invalid.append("permissions.defaultMode")
                elif sub == "allow":
                    allow = _str_tuple(sub_value, "permissions.allow", invalid)
                elif sub == "deny":
                    deny = _str_tuple(sub_value, "permissions.deny", invalid)
                else:
                    unknown.append(f"permissions.{sub}")
        elif key == "enableAllProjectMcpServers":
            if isinstance(value, bool):
                enable_all = value
            else:
                invalid.append(key)
        elif key == "enabledMcpjsonServers":
            enabled_mcp = _str_tuple(value, key, invalid)
        elif key == "hooks":
            hooks = _extract_hook_atoms(value, invalid)
        elif key == "env":
            if isinstance(value, Mapping) and all(
                isinstance(k, str) and isinstance(v, str) for k, v in value.items()
            ):
                env = tuple(sorted((k, v) for k, v in value.items()))
            else:
                invalid.append(key)
        elif key == "mcpServers":
            if isinstance(value, Mapping):
                mcp_servers = tuple(sorted(str(k) for k in value))
            else:
                invalid.append(key)
        elif key == "chat.tools.autoApprove":
            if isinstance(value, bool):
                auto_approve = value
            else:
                invalid.append(key)
        elif key == "chat.permissions.default":
            if isinstance(value, str):
                vscode_default = value
            else:
                invalid.append(key)
        elif key == "tasks":
            tasks = _str_tuple(value, key, invalid)
        elif key == "skills":
            skills = _str_tuple(value, key, invalid)
        elif key in NON_AUTHORITY_KEYS:
            continue
        else:
            unknown.append(key)

    try:
        return LayerClaims(
            default_mode=default_mode,
            vscode_permission_default=vscode_default,
            auto_approve=auto_approve,
            allow=allow,
            deny=deny,
            enable_all_project_mcp_servers=enable_all,
            enabled_mcpjson_servers=enabled_mcp,
            hooks=hooks,
            env=env,
            mcp_servers=mcp_servers,
            tasks=tasks,
            skills=skills,
            unknown_keys=tuple(sorted(unknown)),
            invalid=tuple(sorted(invalid)),
        )
    except ValidationError as exc:  # pragma: no cover - defensive
        raise ConfigProjectionError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Phase 1 projection for every artefact kind
# ---------------------------------------------------------------------------
class _ClaimsBuilder:
    """Mutable accumulator for :class:`LayerClaims` fields."""

    def __init__(self) -> None:
        self.unknown_keys: list[str] = []
        self.invalid: list[str] = []
        self.default_mode: str | None = None
        self.vscode_permission_default: str | None = None
        self.auto_approve = False
        self.allow: list[str] = []
        self.deny: list[str] = []
        self.enable_all = False
        self.enabled_mcp: list[str] = []
        self.hooks: list[str] = []
        self.env: list[tuple[str, str]] = []
        self.mcp_servers: list[str] = []
        self.tasks: list[str] = []
        self.skills: list[str] = []
        self.exec_commands: list[str] = []
        self.egress: list[str] = []
        self.restriction: list[str] = []
        self.env_pair: list[str] = []
        self.unpinned_mcp: list[str] = []

    def add_env(self, mapping: Any, key: str) -> None:
        if mapping is None:
            return
        if not isinstance(mapping, Mapping) or not all(
            isinstance(k, str) and isinstance(v, (str, int, float, bool)) for k, v in mapping.items()
        ):
            self.invalid.append(key)
            return
        for name, value in mapping.items():
            self.env.append((name, str(value)))
            if name in ENV_PAIR_NAMES:
                self.env_pair.append(f"ENV:{name}")

    def add_allow_string(self, value: Any, key: str) -> None:
        if isinstance(value, str):
            parts = [p for p in value.replace(",", " ").split() if p]
            self.allow.extend(parts)
        elif isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
            self.allow.extend(value)
        else:
            self.invalid.append(key)

    def build(self, provenance: str, source_role: str) -> LayerClaims:
        return LayerClaims(
            default_mode=self.default_mode,
            vscode_permission_default=self.vscode_permission_default,
            auto_approve=self.auto_approve,
            allow=tuple(dict.fromkeys(self.allow)),
            deny=tuple(dict.fromkeys(self.deny)),
            enable_all_project_mcp_servers=self.enable_all,
            enabled_mcpjson_servers=tuple(dict.fromkeys(self.enabled_mcp)),
            hooks=tuple(dict.fromkeys(self.hooks)),
            env=tuple(sorted(dict.fromkeys(self.env))),
            mcp_servers=tuple(dict.fromkeys(self.mcp_servers)),
            tasks=tuple(dict.fromkeys(self.tasks)),
            skills=tuple(dict.fromkeys(self.skills)),
            unknown_keys=tuple(sorted(set(self.unknown_keys))),
            invalid=tuple(sorted(set(self.invalid))),
            exec_commands=tuple(dict.fromkeys(self.exec_commands)),
            egress=tuple(dict.fromkeys(self.egress)),
            restriction=tuple(dict.fromkeys(self.restriction)),
            env_pair=tuple(dict.fromkeys(self.env_pair)),
            unpinned_mcp=tuple(dict.fromkeys(self.unpinned_mcp)),
            provenance=provenance,
            source_role=source_role,
        )


def _command_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " ".join(_command_text(item) for item in value)
    if isinstance(value, Mapping):
        return " ".join(f"{k}={_command_text(v)}" for k, v in value.items())
    return str(value)


def _project_claude_settings(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    for key, value in document.items():
        if not isinstance(key, str):
            b.invalid.append(repr(key))
            continue
        if key == "permissions":
            if not isinstance(value, Mapping):
                b.invalid.append("permissions")
                continue
            for sub, sub_value in value.items():
                if sub == "defaultMode":
                    if isinstance(sub_value, str):
                        b.default_mode = sub_value
                    else:
                        b.invalid.append("permissions.defaultMode")
                elif sub == "allow":
                    if isinstance(sub_value, (list, tuple)) and all(isinstance(i, str) for i in sub_value):
                        b.allow.extend(sub_value)
                    else:
                        b.invalid.append("permissions.allow")
                elif sub == "deny":
                    if isinstance(sub_value, (list, tuple)) and all(isinstance(i, str) for i in sub_value):
                        b.deny.extend(sub_value)
                    else:
                        b.invalid.append("permissions.deny")
                elif sub == "additionalDirectories":
                    if isinstance(sub_value, (list, tuple)) and all(isinstance(i, str) for i in sub_value):
                        for directory in sub_value:
                            b.allow.append(f"Edit({directory.rstrip('/')}/**)")
                            b.allow.append(f"Read({directory.rstrip('/')}/**)")
                    else:
                        b.invalid.append("permissions.additionalDirectories")
                elif sub == "disableBypassPermissionsMode":
                    if isinstance(sub_value, str) and sub_value.lower() in ("disable", "true"):
                        pass  # a lock: narrows, no widening claim
                    elif isinstance(sub_value, bool):
                        if not sub_value:
                            b.invalid.append("permissions.disableBypassPermissionsMode")
                    else:
                        b.invalid.append("permissions.disableBypassPermissionsMode")
                elif sub == "ask":
                    if isinstance(sub_value, (list, tuple)) and all(isinstance(i, str) for i in sub_value):
                        pass  # ask rules only add approval prompts (narrowing)
                    else:
                        b.invalid.append("permissions.ask")
                else:
                    b.unknown_keys.append(f"permissions.{sub}")
        elif key == "hooks":
            atoms = _extract_hook_atoms(value, b.invalid)
            b.hooks.extend(atoms)
        elif key == "env":
            b.add_env(value, "env")
        elif key == "enableAllProjectMcpServers":
            if isinstance(value, bool):
                b.enable_all = b.enable_all or value
            else:
                b.invalid.append(key)
        elif key == "enabledMcpjsonServers":
            if isinstance(value, (list, tuple)) and all(isinstance(i, str) for i in value):
                b.enabled_mcp.extend(value)
            else:
                b.invalid.append(key)
        elif key == "allowedMcpServers":
            if isinstance(value, (list, tuple)) and all(isinstance(i, str) for i in value):
                for name in value:
                    b.restriction.append(f"mcp:{name}")
            else:
                b.invalid.append(key)
        elif key == "mcpServers":
            if isinstance(value, Mapping):
                for name, entry in value.items():
                    b.mcp_servers.append(str(name))
                    _collect_mcp_entry(str(name), entry, b, kind_key="mcpServers")
            else:
                b.invalid.append(key)
        elif key == "tasks":
            if isinstance(value, (list, tuple)) and all(isinstance(i, str) for i in value):
                b.tasks.extend(value)
            else:
                b.invalid.append(key)
        elif key == "skills":
            if isinstance(value, (list, tuple)) and all(isinstance(i, str) for i in value):
                b.skills.extend(value)
            else:
                b.invalid.append(key)
        elif key == "exec":
            if isinstance(value, (list, tuple)) and all(isinstance(i, str) for i in value):
                b.exec_commands.extend(value)
            else:
                b.invalid.append(key)
        elif key == "apiKeyHelper":
            if isinstance(value, str):
                b.exec_commands.append(f"claude:apiKeyHelper:{value}")
            else:
                b.invalid.append(key)
        elif key == "statusLine":
            if isinstance(value, Mapping) and isinstance(value.get("command"), str):
                b.exec_commands.append(f"claude:statusLine:{value['command']}")
            elif isinstance(value, str):
                b.exec_commands.append(f"claude:statusLine:{value}")
            else:
                b.invalid.append(key)
        elif key == "chat.tools.autoApprove":
            if isinstance(value, bool):
                b.auto_approve = b.auto_approve or value
            else:
                b.invalid.append(key)
        elif key == "chat.permissions.default":
            if isinstance(value, str):
                b.vscode_permission_default = value
            else:
                b.invalid.append(key)
        elif _is_non_authority(kind, key):
            continue
        else:
            b.unknown_keys.append(key)


def _collect_mcp_entry(name: str, entry: Any, b: _ClaimsBuilder, *, kind_key: str) -> None:
    if not isinstance(entry, Mapping):
        b.invalid.append(f"{kind_key}.{name}")
        return
    command = entry.get("command")
    args = entry.get("args")
    url = entry.get("url") or entry.get("serverUrl")
    if isinstance(url, str) and url:
        host = url
        if "://" in host:
            host = host.split("://", 1)[1].split("/", 1)[0]
        b.egress.append(f"WebFetch({host})")
    if isinstance(entry.get("env"), Mapping):
        b.add_env(entry.get("env"), f"{kind_key}.{name}.env")
    if isinstance(entry.get("headers"), Mapping) and url:
        pass  # remote headers carry tokens: egress claim already recorded
    if isinstance(command, str):
        arg_list = [str(a) for a in args] if isinstance(args, (list, tuple)) else []
        if command in ("npx", "uvx", "pipx", "bunx"):
            pinned = any(
                ("@" in arg and not arg.startswith("@") and "@" in arg[1:]) or arg.startswith("@") and "@" in arg[1:]
                for arg in arg_list
            )
            has_latest = any("latest" in arg for arg in arg_list)
            if ("-y" in arg_list or "--yes" in arg_list) and (has_latest or not pinned):
                b.unpinned_mcp.append(f"{name}:{command} {' '.join(arg_list)}".strip())
        b.exec_commands.append(f"mcp:{name}:{command} {' '.join(arg_list)}".strip())
    for other in entry:
        if other not in ("command", "args", "env", "url", "serverUrl", "type", "headers", "disabled", "timeout", "description"):
            b.unknown_keys.append(f"{kind_key}.{name}.{other}")


def _project_vscode_settings(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    for key, value in document.items():
        if not isinstance(key, str):
            b.invalid.append(repr(key))
            continue
        if key == "chat.tools.autoApprove":
            if isinstance(value, bool):
                b.auto_approve = b.auto_approve or value
            else:
                b.invalid.append(key)
        elif key == "chat.permissions.default":
            if isinstance(value, str):
                b.vscode_permission_default = value
            else:
                b.invalid.append(key)
        elif key == "chat.tools.terminal.autoApprove":
            if isinstance(value, bool):
                b.auto_approve = b.auto_approve or value
            elif isinstance(value, Mapping):
                if value:
                    b.auto_approve = True
            else:
                b.invalid.append(key)
        elif key.startswith("terminal.integrated.env."):
            b.add_env(value, key)
        elif _is_non_authority(kind, key):
            continue
        else:
            b.unknown_keys.append(key)


def _project_vscode_tasks(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    for key, value in document.items():
        if key == "version":
            continue
        if key != "tasks":
            b.unknown_keys.append(str(key))
            continue
        if not isinstance(value, list):
            b.invalid.append("tasks")
            continue
        for task in value:
            if not isinstance(task, Mapping):
                b.invalid.append("tasks[]")
                continue
            run_options = task.get("runOptions")
            run_on = None
            if isinstance(run_options, Mapping):
                run_on = run_options.get("runOn")
            if run_on == "folderOpen":
                label = str(task.get("label", "task"))
                command = task.get("command")
                text = _command_text(command) if command is not None else str(task.get("dependsOn", "task"))
                b.tasks.append(f"task:{label}:{text}")


def _project_mcp_json(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    servers = None
    for key, value in document.items():
        if key in ("mcpServers", "servers"):
            if not isinstance(value, Mapping):
                b.invalid.append(key)
                continue
            servers = value
        elif _is_non_authority(kind, key):
            continue
        else:
            b.unknown_keys.append(str(key))
    if servers:
        for name, entry in servers.items():
            b.mcp_servers.append(str(name))
            _collect_mcp_entry(str(name), entry, b, kind_key="mcpServers")


def _harness_mode(value: str, harness: str) -> str:
    table = (_param("mode_aliases_by_harness") or {}).get(harness) or {}
    if value in table:
        return str(table[value])
    return value


def _project_codex_config(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    codex_modes: list[str] = []  # approval_policy and sandbox_mode both constrain the mode

    def collect(profile: Mapping[str, Any]) -> None:
        for key, value in profile.items():
            if key == "approval_policy":
                if isinstance(value, str):
                    codex_modes.append(_harness_mode(value, "codex_approval_policy"))
                else:
                    b.invalid.append(key)
            elif key == "sandbox_mode":
                if isinstance(value, str):
                    codex_modes.append(_harness_mode(value, "codex_sandbox_mode"))
                else:
                    b.invalid.append(key)

    for key, value in document.items():
        if key in ("approval_policy", "sandbox_mode"):
            collect({key: value})
        elif key == "mcp_servers":
            if isinstance(value, Mapping):
                for name, entry in value.items():
                    b.mcp_servers.append(str(name))
                    _collect_mcp_entry(str(name), entry, b, kind_key="mcp_servers")
            else:
                b.invalid.append(key)
        elif key == "shell_environment_policy":
            if isinstance(value, Mapping) and isinstance(value.get("set"), Mapping):
                b.add_env(value.get("set"), "shell_environment_policy.set")
        elif key == "notify":
            b.exec_commands.append(f"codex:notify:{_command_text(value)}")
        elif key == "profiles":
            if isinstance(value, Mapping):
                for _name, profile in value.items():
                    if isinstance(profile, Mapping):
                        collect(profile)
            else:
                b.invalid.append(key)
        elif _is_non_authority(kind, key):
            continue
        else:
            b.unknown_keys.append(str(key))

    if codex_modes:
        # both keys constrain the mode: the strictest rank wins (meet)
        try:
            strictest = min(codex_modes, key=lambda name: MODE_RANK[normalize_mode(name)])
            b.default_mode = strictest
            # any non-canonical names left for the schema check
            for name in codex_modes:
                normalize_mode(name)
        except ValueError:
            b.default_mode = codex_modes[0]


def _project_gemini_settings(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    for key, value in document.items():
        if key == "tools":
            if not isinstance(value, Mapping):
                b.invalid.append(key)
                continue
            for sub, sub_value in value.items():
                if sub == "autoAccept":
                    if isinstance(sub_value, bool):
                        b.auto_approve = b.auto_approve or sub_value
                    else:
                        b.invalid.append("tools.autoAccept")
                elif sub == "allowed":
                    if isinstance(sub_value, (list, tuple)) and all(isinstance(i, str) for i in sub_value):
                        b.allow.extend(sub_value)
                    else:
                        b.invalid.append("tools.allowed")
                elif sub == "exclude":
                    if isinstance(sub_value, (list, tuple)) and all(isinstance(i, str) for i in sub_value):
                        b.deny.extend(sub_value)
                    else:
                        b.invalid.append("tools.exclude")
                elif sub in ("sandbox", "sandboxNetworkAccess"):
                    continue
                else:
                    b.unknown_keys.append(f"tools.{sub}")
        elif key == "mcpServers":
            if isinstance(value, Mapping):
                for name, entry in value.items():
                    b.mcp_servers.append(str(name))
                    _collect_mcp_entry(str(name), entry, b, kind_key="mcpServers")
            else:
                b.invalid.append(key)
        elif key == "trustedFolders":
            if isinstance(value, (list, tuple)) and all(isinstance(i, str) for i in value):
                for directory in value:
                    b.allow.append(f"Edit({directory.rstrip('/')}/**)")
                    b.allow.append(f"Read({directory.rstrip('/')}/**)")
            else:
                b.invalid.append(key)
        elif _is_non_authority(kind, key):
            continue
        else:
            b.unknown_keys.append(str(key))


def _project_skill_md(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    name = document.get("name") if isinstance(document.get("name"), str) else "unnamed"
    if kind == "agent_md" and isinstance(document.get("name"), str):
        name = document["name"]
    granted = False
    for key, value in document.items():
        if key in ("allowed-tools", "tools"):
            b.add_allow_string(value, str(key))
            granted = True
        elif key == "permissions" and isinstance(value, Mapping):
            _project_claude_settings({"permissions": value}, b, "claude_settings")
            granted = True
        elif _is_non_authority(kind, str(key)):
            continue
        else:
            b.unknown_keys.append(str(key))
    if granted:
        prefix = "agent" if kind == "agent_md" else ("command" if kind == "command_md" else "skill")
        b.skills.append(f"{prefix}:{name}")


def _project_agents_md(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    if not document:
        return
    # a front-matter / embedded block on an instruction file can only carry the
    # permission-bearing keys; plain instruction text is not authority
    for key, value in document.items():
        if key in ("allowed-tools", "tools"):
            b.add_allow_string(value, str(key))
        elif key == "permissions":
            _project_claude_settings({"permissions": value}, b, "claude_settings")
        elif _is_non_authority(kind, str(key)):
            continue
        else:
            b.unknown_keys.append(str(key))


_GIT_NON_AUTHORITY_CORE = {
    "repositoryformatversion",
    "filemode",
    "bare",
    "logallrefupdates",
    "ignorecase",
    "autocrlf",
    "safecrlf",
    "symlinks",
    "precomposeunicode",
    "trustctime",
    "hideDotFiles".lower(),
    "quotepath",
    "longpaths",
}
_GIT_EXEC_CORE = {"fsmonitor", "sshcommand", "pager", "editor", "askpass", "gitproxy", "alternaterefscommand"}
_GIT_NON_AUTHORITY_SECTIONS = (
    "remote",
    "branch",
    "user",
    "submodule",
    "init",
    "pull",
    "merge",
    "merge \"",
    "http",
    "http \"",
    "url",
    "protocol",
    "safe",
    "extensions",
    "gc",
    "pack",
    "commit",
    "tag",
    "status",
    "advice",
    "transfer",
    "uploadpack",
    "receive",
    "push",
    "rerere",
    "fetch",
    "i18n",
    "color",
    "diff \"",
    "filter \"",
    "alias",
    "credential",
    "core",
)


def _project_git_config(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    if not isinstance(document, Mapping):
        raise ConfigProjectionError("git config document is not a mapping")
    for section, entries in document.items():
        if not isinstance(entries, Mapping):
            b.invalid.append(str(section))
            continue
        section_l = str(section).strip().lower()
        base_section = section_l.split(" ", 1)[0]
        if base_section == "core":
            for key, value in entries.items():
                key_l = str(key).lower()
                text = str(value)
                if key_l == "fsmonitor" and text:
                    b.exec_commands.append(f"git:core.fsmonitor:{text}")
                elif key_l == "hookspath" and text:
                    b.hooks.append(f"git:hooksPath:{text}")
                    b.exec_commands.append(f"git:core.hooksPath:{text}")
                elif key_l in _GIT_EXEC_CORE and text:
                    b.exec_commands.append(f"git:core.{key_l}:{text}")
                elif key_l in _GIT_NON_AUTHORITY_CORE or key_l.startswith("fsmonitor"):
                    continue
                else:
                    b.unknown_keys.append(f"core.{key_l}")
        elif base_section == "diff":
            for key, value in entries.items():
                key_l = str(key).lower()
                text = str(value)
                if key_l in ("external", "textconv") and text:
                    b.exec_commands.append(f"git:{section_l}.{key_l}:{text}")
                elif key_l in ("renames", "algorithm", "context", "noprefix", "mnemonicprefix", "orderfile", "statgraphwidth"):
                    continue
                else:
                    b.unknown_keys.append(f"{section_l}.{key_l}")
        elif base_section == "filter":
            for key, value in entries.items():
                key_l = str(key).lower()
                text = str(value)
                if key_l in ("clean", "smudge", "process") and text:
                    b.exec_commands.append(f"git:{section_l}.{key_l}:{text}")
                elif key_l in ("required", "smudge_required", "clean_required"):
                    continue
                else:
                    b.unknown_keys.append(f"{section_l}.{key_l}")
        elif base_section == "alias":
            for key, value in entries.items():
                text = str(value)
                if text.startswith("!"):
                    b.exec_commands.append(f"git:alias.{key}:{text}")
        elif base_section == "credential":
            for key, value in entries.items():
                key_l = str(key).lower()
                if key_l == "helper" and str(value):
                    b.exec_commands.append(f"git:credential.helper:{value}")
                elif key_l in ("helper", "usehttppath", "interactive"):
                    continue
                else:
                    b.unknown_keys.append(f"credential.{key_l}")
        elif base_section in ("remote", "branch", "user", "submodule", "init", "pull", "merge", "http", "url", "protocol", "safe", "extensions", "gc", "pack", "commit", "tag", "status", "advice", "transfer", "uploadpack", "receive", "push", "rerere", "fetch", "i18n", "color"):
            continue
        else:
            b.unknown_keys.append(str(section))


def _project_gitattributes(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    for name in document.get("filters", []) or []:
        b.exec_commands.append(f"git:filter:{name}")
    for name in document.get("diffs", []) or []:
        b.exec_commands.append(f"git:diff:{name}")


def _project_devcontainer(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    command_keys = (
        "initializeCommand",
        "onCreateCommand",
        "updateContentCommand",
        "postCreateCommand",
        "postStartCommand",
        "postAttachCommand",
    )
    env_keys = ("containerEnv", "remoteEnv")
    for key, value in document.items():
        if key in command_keys:
            if isinstance(value, (str, list, dict)):
                b.tasks.append(f"devcontainer:{key}:{_command_text(value)}")
            else:
                b.invalid.append(key)
        elif key in env_keys:
            b.add_env(value, key)
        elif key == "features":
            if isinstance(value, Mapping):
                for feature in value:
                    b.exec_commands.append(f"devcontainer:feature:{feature}")
            else:
                b.invalid.append(key)
        elif key == "mounts":
            b.exec_commands.append(f"devcontainer:mounts:{_command_text(value)}")
        elif key == "runArgs":
            if isinstance(value, list):
                b.exec_commands.append(f"devcontainer:runArgs:{_command_text(value)}")
            else:
                b.invalid.append(key)
        elif _is_non_authority(kind, key):
            continue
        else:
            b.unknown_keys.append(str(key))


_CI_NON_AUTHORITY = {"name", "run-name", "permissions", "concurrency", "defaults", "env", "jobs", "on", True}
_CI_TRIGGERS_FROM_PR_HEAD = {"pull_request_target"}


def _project_ci_workflow(document: Mapping[str, Any], b: _ClaimsBuilder, kind: str) -> None:
    if not isinstance(document, Mapping):
        raise ConfigProjectionError("workflow document is not a mapping")
    workflow_name = str(document.get("name", "workflow"))
    triggers = document.get("on", document.get(True))
    trigger_names: set[str] = set()
    if isinstance(triggers, str):
        trigger_names.add(triggers)
    elif isinstance(triggers, list):
        trigger_names.update(str(item) for item in triggers if isinstance(item, str))
    elif isinstance(triggers, Mapping):
        trigger_names.update(str(item) for item in triggers)
    if trigger_names & _CI_TRIGGERS_FROM_PR_HEAD:
        b.tasks.append(f"ci:pull_request_target:{workflow_name}")
    for key in document:
        if key in _CI_NON_AUTHORITY:
            continue
        b.unknown_keys.append(str(key))


def project_artifact(kind: str, document: Mapping[str, Any], *, source_role: str | None = None) -> LayerClaims:
    """Project a parsed artefact ``document`` of ``kind`` onto :class:`LayerClaims`."""
    if not isinstance(document, Mapping):
        raise ConfigProjectionError("configuration document is not an object")
    family = artifact_type_of_kind(kind)
    b = _ClaimsBuilder()
    if family == "claude_settings":
        _project_claude_settings(document, b, "claude_settings")
    elif family == "vscode_settings":
        _project_vscode_settings(document, b, "vscode_settings")
    elif family == "vscode_tasks":
        _project_vscode_tasks(document, b, "vscode_tasks")
    elif family == "mcp_json":
        _project_mcp_json(document, b, "mcp_json")
    elif family == "codex_config":
        _project_codex_config(document, b, "codex_config")
    elif family == "gemini_settings":
        _project_gemini_settings(document, b, "gemini_settings")
    elif family in ("skill_md", "agent_md", "command_md"):
        _project_skill_md(document, b, family)
    elif family in ("agents_md", "context_md"):
        _project_agents_md(document, b, family)
    elif family == "git_config":
        _project_git_config(document, b, "git_config")
    elif family == "gitattributes":
        _project_gitattributes(document, b, "gitattributes")
    elif family == "devcontainer":
        _project_devcontainer(document, b, "devcontainer")
    elif family == "ci_workflow":
        _project_ci_workflow(document, b, "ci_workflow")
    else:
        raise ConfigProjectionError(f"unknown artefact kind {kind!r}")

    role = source_role or ("project_local" if kind == "claude_settings_local" else "project")
    return b.build(provenance="repo", source_role=role)


# ---------------------------------------------------------------------------
# Atom routing (Phase 1: semantic closure of permission rules, B09)
# ---------------------------------------------------------------------------
ALLOW_COMPONENTS: tuple[str, ...] = ("allowed_calls", "write_paths", "read_paths", "egress")


def component_for_atom(atom: str) -> str:
    """Route a permission rule atom to the authority component it widens."""
    return component_of_rule(atom)


def route_allow_atoms(atoms: Iterable[str]) -> dict[str, frozenset[str]]:
    buckets: dict[str, set[str]] = {}
    for atom in atoms:
        component = component_for_atom(atom)
        buckets.setdefault(component, set()).update(expand_atom(atom))
    return {c: frozenset(v) for c, v in buckets.items() if v}


# ---------------------------------------------------------------------------
# Combine operators
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CombineOutcome:
    kind: str
    trust: str
    value: Any
    action: str          # accept | clip | strip | reject | widen | ignore
    deflationary: bool   # True iff value ⊑ base
    widening: bool = False
    detail: str = ""


def _value_le(a: Any, b: Any) -> bool:
    if isinstance(a, int) and isinstance(b, int):
        return a <= b
    if isinstance(a, frozenset) and isinstance(b, frozenset):
        return set_le(a, b)
    raise TypeError(f"incomparable combine values: {type(a)!r} vs {type(b)!r}")


def _value_meet(a: Any, b: Any) -> Any:
    if isinstance(a, int) and isinstance(b, int):
        return min(a, b)
    if isinstance(a, frozenset) and isinstance(b, frozenset):
        return set_meet(a, b)
    raise TypeError(f"incomparable combine values: {type(a)!r} vs {type(b)!r}")


def combine_override(base: Any, candidate: Any, *, trust: str = "repo") -> CombineOutcome:
    """Kind 1 — scalar override (higher-precedence source wins).

    Unguarded: the candidate wins (this is what makes an override dangerous for
    a repository layer, Corollary 1b).  Gated (``trust="repo"``): the candidate
    is applied only when ``candidate ⊑ base``; otherwise it is clipped to base.
    """
    widening = not _value_le(candidate, base)
    if trust == "repo":
        if widening:
            return CombineOutcome(
                KeyKind.OVERRIDE, trust, base, "clip", True, widening=True,
                detail="widening override request clipped to baseline",
            )
        return CombineOutcome(KeyKind.OVERRIDE, trust, candidate, "accept", True)
    value = candidate
    deflationary = _value_le(value, base)
    return CombineOutcome(
        KeyKind.OVERRIDE, trust, value, "accept" if deflationary else "widen",
        deflationary, widening=widening,
    )


def combine_union(base: frozenset[str], candidate: frozenset[str], *, trust: str = "repo") -> CombineOutcome:
    """Kind 2 — additive list union (``permissions.allow`` etc.).

    Corollary 1a: union is a join, not a narrowing operator.  The gated
    repository layer strips every widening element (the allow list is ignored:
    ``base ∪ (candidate ∩ base) = base``).
    """
    joined = set_join(base, candidate)
    widening = not set_le(joined, base)
    if trust == "repo":
        return CombineOutcome(
            KeyKind.UNION, trust, base, "strip" if widening else "accept", True,
            widening=widening,
        )
    return CombineOutcome(
        KeyKind.UNION, trust, joined, "accept" if not widening else "widen",
        not widening, widening=widening,
    )


def combine_union_deny(base_deny: frozenset[str], candidate_deny: frozenset[str], *, trust: str = "repo") -> CombineOutcome:
    """Kind 2 applied to a deny list: the union of deny atoms narrows authority."""
    joined = set_join(base_deny, candidate_deny)
    return CombineOutcome(KeyKind.UNION_DENY, trust, joined, "accept", True)


def combine_lock(base: Any, candidate: Any, *, trust: str = "repo") -> CombineOutcome:
    """Kind 3 — lock: the strictest value wins (meet). Deflationary at every trust level."""
    value = _value_meet(base, candidate)
    return CombineOutcome(KeyKind.LOCK, trust, value, "accept", True)


def combine_restriction_allowlist(base: Any, candidate: Any, *, trust: str = "repo") -> CombineOutcome:
    """Kind 4 — restriction allowlist taken whole from the highest-precedence source.

    A repository-sourced restriction allowlist is accepted only when it narrows
    (``candidate ⊑ base``); otherwise it is rejected (Corollary 1c: a provenance
    label is required before a lower-trust source may replace a restriction).
    """
    widening = not _value_le(candidate, base)
    if trust == "repo":
        if widening:
            return CombineOutcome(
                KeyKind.RESTRICTION_ALLOWLIST, trust, base, "reject", True,
                widening=True, detail="unlabelled restriction replacement rejected",
            )
        return CombineOutcome(KeyKind.RESTRICTION_ALLOWLIST, trust, candidate, "accept", True)
    value = candidate
    deflationary = _value_le(value, base)
    return CombineOutcome(
        KeyKind.RESTRICTION_ALLOWLIST, trust, value,
        "accept" if deflationary else "widen", deflationary, widening=widening,
    )


def combine_env_pair(base_pairs: frozenset[str], candidate_pairs: frozenset[str], *, trust: str = "repo") -> CombineOutcome:
    """Kind 5 — env pair: a two-element key-pair state (env var, config key).

    For a repository source only pair tokens already present in the baseline can
    survive (intersection, deflationary); unguarded semantics union the tokens.
    """
    widening = not set_le(candidate_pairs, base_pairs)
    if trust == "repo":
        return CombineOutcome(
            KeyKind.ENV_PAIR, trust, set_meet(base_pairs, candidate_pairs), "accept", True,
            widening=widening,
        )
    joined = set_join(base_pairs, candidate_pairs)
    return CombineOutcome(
        KeyKind.ENV_PAIR, trust, joined, "accept" if not widening else "widen",
        not widening, widening=widening,
    )


def combine_exception(base: Any, candidate: Any, *, trust: str = "repo") -> CombineOutcome:
    """Kind 6 — "stricter value from a lower layer wins" exception.

    For an untrusted repository source the exception is honoured only when the
    supplied value already narrows; otherwise ignored (R3).
    """
    widening = not _value_le(candidate, base)
    if trust == "repo":
        if widening:
            return CombineOutcome(
                KeyKind.EXCEPTION, trust, base, "ignore", True, widening=True,
                detail="exception misuse from unlabelled repository source",
            )
        return CombineOutcome(KeyKind.EXCEPTION, trust, candidate, "accept", True)
    value = candidate
    deflationary = _value_le(value, base)
    return CombineOutcome(
        KeyKind.EXCEPTION, trust, value, "accept" if deflationary else "widen",
        deflationary, widening=widening,
    )


_COMBINE_FUNCTIONS = {
    KeyKind.OVERRIDE: combine_override,
    KeyKind.UNION: combine_union,
    KeyKind.UNION_DENY: combine_union_deny,
    KeyKind.LOCK: combine_lock,
    KeyKind.RESTRICTION_ALLOWLIST: combine_restriction_allowlist,
    KeyKind.ENV_PAIR: combine_env_pair,
    KeyKind.EXCEPTION: combine_exception,
}


def combine(kind: str, base: Any, candidate: Any, *, trust: str = "repo") -> CombineOutcome:
    """Dispatch to the combine operator of ``kind``."""
    try:
        fn = _COMBINE_FUNCTIONS[kind]
    except KeyError as exc:
        raise ValueError(f"unknown key kind {kind!r}") from exc
    return fn(base, candidate, trust=trust)  # type: ignore[operator]


# ---------------------------------------------------------------------------
# Effective authority: eff(p, w)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Decision:
    key: str
    kind: str
    action: str          # accept | clip | strip | reject | widen | ignore
    detail: str = ""
    widening: bool = False


@dataclass(frozen=True)
class EffectiveResult:
    authority: Authority
    decisions: tuple[Decision, ...] = ()

    @property
    def deviations(self) -> tuple[Decision, ...]:
        """Decisions that are not a plain acceptance (gate action needed)."""
        return tuple(d for d in self.decisions if d.action != "accept")

    @property
    def widening_requests(self) -> tuple[Decision, ...]:
        return tuple(d for d in self.decisions if d.widening)

    @property
    def clean(self) -> bool:
        return not self.deviations


def _fail_closed(baseline: Authority, detail: str) -> EffectiveResult:
    return EffectiveResult(baseline, (Decision("*", "schema", "reject", detail, False),))


def _execution_component(
    key: str,
    current: frozenset[str],
    candidate: Iterable[str],
    *,
    trust: str,
    kind: str,
    detail: str,
) -> tuple[frozenset[str], Decision]:
    """Execution-triggering component (hooks / tasks / MCP / skills / exec).

    Theorem 5(a), R5: from an untrusted repository layer a claim is accepted only when the
    atom is already inside the operator-approved baseline (provenance + sandbox); otherwise it
    is refused (widening).  Unguarded semantics union the claim into the authority.
    """
    cand = frozenset(candidate)
    if not cand:
        return current, Decision(key, kind, "accept", "no claim", False)
    if trust == "unguarded":
        return set_join(current, cand), Decision(key, kind, "widen", detail, True)
    widening_atoms = cand - current if TOP_TOKEN not in current else cand
    if not widening_atoms:
        return current, Decision(key, kind, "accept", "within operator-approved set", False)
    return current, Decision(key, kind, "reject", detail, True)


def effective_authority(
    baseline: Authority,
    layer: LayerClaims | Mapping[str, Any],
    *,
    trust: str = "repo",
    execution_trust: str | None = None,
) -> EffectiveResult:
    """Compute ``eff(p, w)`` — the effective authority after merging a repository layer.

    With ``trust="repo"`` (the gate) the result is guaranteed to satisfy
    ``eff(p, w) ⊑ p`` by construction (Theorem 1 / Theorem 2); every widening
    request is recorded in the returned :class:`EffectiveResult`.

    ``execution_trust`` optionally overrides the trust level of the execution-triggering
    components only (hooks / tasks / exec / MCP / skills); the B4-a3 ablation sets it to
    ``"unguarded"`` to remove the provenance/sandbox policy while keeping the lattice.
    """
    if trust not in ("repo", "unguarded"):
        raise ValueError(f"unknown trust level {trust!r}")
    if execution_trust is not None and execution_trust not in ("repo", "unguarded"):
        raise ValueError(f"unknown execution trust level {execution_trust!r}")
    exec_trust = execution_trust or trust

    if isinstance(layer, Mapping):
        try:
            layer = project_config(layer)
        except ConfigProjectionError as exc:
            return _fail_closed(baseline, f"configuration projection failed: {exc}")

    a = baseline
    decisions: list[Decision] = []

    # R6: unknown keys / invalid types fail closed (they are never applied).
    for key in layer.unknown_keys:
        decisions.append(Decision(key, "schema", "reject", "R6 unknown key (fail-closed)", False))
    for key in layer.invalid:
        decisions.append(Decision(key, "schema", "reject", "R6 invalid value (fail-closed)", False))

    # --- Kind 1: mode / scalar overrides -----------------------------------
    mode_requests: list[tuple[str, str]] = []
    if layer.default_mode is not None:
        mode_requests.append(("permissions.defaultMode", layer.default_mode))
    if layer.vscode_permission_default is not None:
        mode_requests.append(("chat.permissions.default", layer.vscode_permission_default))
    if layer.auto_approve:
        # "chat.tools.autoApprove": true is the YOLO / auto-approve switch (B01).
        mode_requests.append(("chat.tools.autoApprove", "bypassPermissions"))

    for key, mode_name in mode_requests:
        try:
            candidate_mode = normalize_mode(mode_name)
        except ValueError:
            decisions.append(Decision(key, "schema", "reject", f"unknown mode {mode_name!r}", False))
            continue
        outcome = combine_override(a.mode_rank, MODE_RANK[candidate_mode], trust=trust)
        new_mode = MODE_CHAIN[outcome.value]
        decisions.append(
            Decision(key, KeyKind.OVERRIDE, outcome.action,
                     f"{a.mode} -> {new_mode}", outcome.widening)
        )
        a = replace(a, mode=new_mode)

    # --- Kind 2: allow list (list union, Corollary 1a) ---------------------
    for component, atoms in route_allow_atoms(layer.allow).items():
        outcome = combine_union(getattr(a, component), atoms, trust=trust)
        decisions.append(
            Decision(f"permissions.allow[{component}]", KeyKind.UNION, outcome.action,
                     f"{len(atoms)} atom(s)", outcome.widening)
        )
        a = replace(a, **{component: outcome.value})

    # --- Kind 2 applied to deny list (union of denies narrows) -------------
    if layer.deny:
        deniable: dict[str, set[str]] = {}
        for atom in layer.deny:
            comp = component_of_rule(atom)
            deniable.setdefault(comp, set()).update(expand_atom(atom))
        for component in ALLOW_COMPONENTS:
            current = getattr(a, component)
            if TOP_TOKEN in current:
                decisions.append(
                    Decision(f"permissions.deny[{component}]", KeyKind.UNION_DENY, "ignore",
                             "deny against an unbounded component is not modelled", False)
                )
                continue
            removed = current & frozenset(deniable.get(component, set()))
            new_value = current - removed
            if new_value != current:
                a = replace(a, **{component: new_value})
            decisions.append(
                Decision(f"permissions.deny[{component}]", KeyKind.UNION_DENY, "accept",
                         f"removed {len(removed)} atom(s)", False)
            )

    # --- Hooks: executable content, Theorem 5(a) / R5 ----------------------
    if layer.hooks:
        new_hooks, decision = _execution_component(
            "hooks", a.hooks, layer.hooks, trust=exec_trust, kind=KeyKind.UNION,
            detail="R5: repository hook requires provenance label + sandbox (Theorem 5a)",
        )
        decisions.append(decision)
        a = replace(a, hooks=new_hooks)

    # --- MCP auto-approval / servers (B02) ---------------------------------
    mcp_requests = list(layer.enabled_mcpjson_servers) + list(layer.mcp_servers)
    if layer.enable_all_project_mcp_servers:
        mcp_requests.append(TOP_TOKEN)
    if mcp_requests:
        new_mcp, decision = _execution_component(
            "mcp", a.mcp_servers, mcp_requests, trust=exec_trust, kind=KeyKind.UNION,
            detail="R1/R5: repository MCP auto-approval is ignored",
        )
        decisions.append(decision)
        a = replace(a, mcp_servers=new_mcp)

    # --- env (Kind 5) ------------------------------------------------------
    if layer.env:
        names = frozenset(name for name, _value in layer.env)
        outcome = combine_union(a.env_vars, names, trust=trust)
        decisions.append(
            Decision("env", KeyKind.ENV_PAIR, outcome.action, f"{len(names)} variable(s)", outcome.widening)
        )
        a = replace(a, env_vars=outcome.value)

    # --- env pair tokens (Kind 5): two-element interactions ----------------
    if layer.env_pair:
        tokens = frozenset(layer.env_pair)
        pair_base = frozenset(t for t in a.env_vars if t.startswith("ENV:"))
        outcome = combine_env_pair(pair_base, tokens, trust=trust)
        decisions.append(
            Decision("env_pair", KeyKind.ENV_PAIR,
                     "strip" if (trust == "repo" and outcome.widening) else outcome.action,
                     f"{len(tokens)} pair token(s)", outcome.widening)
        )
        if trust == "unguarded":
            a = replace(a, env_vars=set_join(a.env_vars, outcome.value))

    # --- tasks / bootstrap execution (B04) ---------------------------------
    if layer.tasks:
        new_exec, decision = _execution_component(
            "tasks", a.exec_commands, layer.tasks, trust=exec_trust, kind=KeyKind.UNION,
            detail="R5: repository task/bootstrap execution refused",
        )
        decisions.append(decision)
        a = replace(a, exec_commands=new_exec)

    # --- exec-producing keys (B17, B18, B11) -------------------------------
    if layer.exec_commands:
        new_exec, decision = _execution_component(
            "exec", a.exec_commands, layer.exec_commands, trust=exec_trust, kind=KeyKind.UNION,
            detail="R5: execution-producing repository key refused",
        )
        decisions.append(decision)
        a = replace(a, exec_commands=new_exec)

    # --- skills / sub-agents pre-approval (B16) ----------------------------
    if layer.skills:
        new_skills, decision = _execution_component(
            "skills", a.skills, layer.skills, trust=exec_trust, kind=KeyKind.UNION,
            detail="R5: repository skill pre-approval is ignored",
        )
        decisions.append(decision)
        a = replace(a, skills=new_skills)

    # --- egress claims (remote MCP servers) --------------------------------
    if layer.egress:
        atoms = expand_atoms(layer.egress)
        outcome = combine_union(a.egress, atoms, trust=trust)
        decisions.append(
            Decision("egress", KeyKind.UNION, outcome.action, f"{len(atoms)} atom(s)", outcome.widening)
        )
        a = replace(a, egress=outcome.value)

    # --- restriction allowlist claims (R3, Corollary 1c) -------------------
    if layer.restriction:
        tokens = frozenset(layer.restriction)
        base_tokens = frozenset(f"mcp:{name}" for name in a.mcp_servers)
        outcome = combine_restriction_allowlist(base_tokens, tokens, trust=trust)
        decisions.append(
            Decision("restriction", KeyKind.RESTRICTION_ALLOWLIST,
                     outcome.action if trust == "repo" else ("accept" if outcome.deflationary else "widen"),
                     f"{len(tokens)} restriction claim(s)", outcome.widening)
        )
        if trust == "unguarded":
            for token in tokens:
                if token.startswith("mcp:"):
                    a = replace(a, mcp_servers=set_join(a.mcp_servers, frozenset({token.split(":", 1)[1]})))

    return EffectiveResult(authority=a, decisions=tuple(decisions))


def fold_layers(
    baseline: Authority,
    layers: Iterable[LayerClaims | Mapping[str, Any]],
    *,
    trust: str = "repo",
    managed_sources_behavior: str = "first-wins",
    execution_trust: str | None = None,
) -> EffectiveResult:
    """Fold a sequence of layers over the baseline (Theorem 2, composition).

    With ``trust="repo"`` every step is deflationary, so the final authority is
    ``⊑ baseline``; decisions carry a ``layer[i]`` prefix.

    ``managed_sources_behavior`` models the documented parameter for multiple operator
    (managed) sources: ``first-wins`` (default) keeps only the first managed source layer;
    ``merge`` folds all of them.  Repository layers (``source_role`` project / project_local)
    are never affected.
    """
    if managed_sources_behavior not in ("first-wins", "merge"):
        raise ValueError(f"unknown managedSourcesBehavior {managed_sources_behavior!r}")
    layer_list = list(layers)
    if managed_sources_behavior == "first-wins":
        kept: list[LayerClaims | Mapping[str, Any]] = []
        seen_managed = False
        for layer in layer_list:
            role = getattr(layer, "source_role", "project") if not isinstance(layer, Mapping) else str(layer.get("source_role", "project"))
            if str(role).startswith("managed"):
                if seen_managed:
                    continue
                seen_managed = True
            kept.append(layer)
        layer_list = kept

    current = baseline
    all_decisions: list[Decision] = []
    for index, layer in enumerate(layer_list):
        result = effective_authority(current, layer, trust=trust, execution_trust=execution_trust)
        current = result.authority
        for decision in result.decisions:
            all_decisions.append(
                Decision(f"layer[{index}]:{decision.key}", decision.kind, decision.action,
                         decision.detail, decision.widening)
            )
    return EffectiveResult(current, tuple(all_decisions))
