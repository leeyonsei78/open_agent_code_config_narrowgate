"""Narrowing-only layered merge (Phase 0 minimal).

Implements *Definition 4.1* (layered merge), *Definition 4.2* (narrowing-only)
and the key-kind combine operators of docs/FORMAL_MODEL.md § 3–§ 4 for the
repository-controlled configuration layer:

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

* ``trust="repo"`` (the gate): the repository layer is untrusted, so every
  operator is required to be *deflationary* (``f_k(x, y) ⊑_k x``).  A widening
  request is clipped, stripped or rejected and recorded as a :class:`Decision`.
* ``trust="unguarded"`` (baseline B0 behavioural model): the raw documented
  operator semantics are applied unchanged, which may widen authority.

The Phase 0 repository configuration schema is a strict subset of the keys seen
in the blueprint anchors (Claude Code ``settings.json`` and VS Code
``settings.json``).  Unknown keys or wrong types are *kept* and fail closed
(R6).  Every other harness artefact (hooks content, MCP configs, TOML, tasks,
skills, git config) is Phase 1.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from pydantic import BaseModel, ConfigDict, ValidationError

from .lattice import (
    Authority,
    MODE_CHAIN,
    MODE_RANK,
    TOP_TOKEN,
    join,
    le,
    set_join,
    set_le,
    set_meet,
)

__all__ = [
    "KeyKind",
    "Decision",
    "EffectiveResult",
    "LayerClaims",
    "ConfigProjectionError",
    "CombineOutcome",
    "NON_AUTHORITY_KEYS",
    "MODE_ALIASES",
    "project_config",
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
MODE_ALIASES: dict[str, str] = {"autoApprove": "auto", "ask": "default"}


def normalize_mode(name: str) -> str:
    """Map a harness mode name onto :data:`narrowgate.lattice.MODE_CHAIN`."""
    if name in MODE_RANK:
        return name
    if name in MODE_ALIASES:
        return MODE_ALIASES[name]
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


def project_config(document: Mapping[str, Any]) -> LayerClaims:
    """Project a parsed config document onto :class:`LayerClaims`.

    Unknown keys and type errors are recorded (never dropped silently) so that
    the gate can fail closed (R6).
    """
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
# Atom routing (Phase 0 simplification: prefix routing only, no glob closure)
# ---------------------------------------------------------------------------
_ATOM_ROUTES: tuple[tuple[str, str], ...] = (
    ("Edit(", "write_paths"),
    ("Write(", "write_paths"),
    ("Read(", "read_paths"),
    ("WebFetch(", "egress"),
    ("WebSearch(", "egress"),
)

ALLOW_COMPONENTS: tuple[str, ...] = ("allowed_calls", "write_paths", "read_paths", "egress")


def component_for_atom(atom: str) -> str:
    """Route a permission rule atom to the authority component it widens."""
    for prefix, component in _ATOM_ROUTES:
        if atom.startswith(prefix):
            return component
    return "allowed_calls"


def route_allow_atoms(atoms: Iterable[str]) -> dict[str, frozenset[str]]:
    buckets: dict[str, set[str]] = {c: set() for c in ALLOW_COMPONENTS}
    for atom in atoms:
        buckets[component_for_atom(atom)].add(atom)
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


def effective_authority(
    baseline: Authority,
    layer: LayerClaims | Mapping[str, Any],
    *,
    trust: str = "repo",
) -> EffectiveResult:
    """Compute ``eff(p, w)`` — the effective authority after merging a repository layer.

    With ``trust="repo"`` (the gate) the result is guaranteed to satisfy
    ``eff(p, w) ⊑ p`` by construction (Theorem 1 / Theorem 2); every widening
    request is recorded in the returned :class:`EffectiveResult`.
    """
    if trust not in ("repo", "unguarded"):
        raise ValueError(f"unknown trust level {trust!r}")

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
        deny = frozenset(layer.deny)
        for component in ALLOW_COMPONENTS:
            current = getattr(a, component)
            if TOP_TOKEN in current:
                decisions.append(
                    Decision(f"permissions.deny[{component}]", KeyKind.UNION_DENY, "ignore",
                             "deny against an unbounded component is not modelled in Phase 0", False)
                )
                continue
            removed = current & deny
            new_value = current - deny
            if new_value != current:
                a = replace(a, **{component: new_value})
            decisions.append(
                Decision(f"permissions.deny[{component}]", KeyKind.UNION_DENY, "accept",
                         f"removed {len(removed)} atom(s)", False)
            )

    # --- Hooks: executable content, Theorem 5(a) / R5 ----------------------
    if layer.hooks:
        if trust == "unguarded":
            a = replace(a, hooks=set_join(a.hooks, frozenset(layer.hooks)))
            decisions.append(Decision("hooks", KeyKind.UNION, "widen",
                                      f"{len(layer.hooks)} hook(s) applied", True))
        else:
            decisions.append(
                Decision("hooks", KeyKind.UNION, "reject",
                         "R5: repository hook requires provenance label + sandbox (Theorem 5a)", True)
            )

    # --- MCP auto-approval / servers (B02) ---------------------------------
    mcp_requests = list(layer.enabled_mcpjson_servers) + list(layer.mcp_servers)
    if layer.enable_all_project_mcp_servers:
        mcp_requests.append(TOP_TOKEN)
    if mcp_requests:
        if trust == "unguarded":
            a = replace(a, mcp_servers=set_join(a.mcp_servers, frozenset(mcp_requests)))
            decisions.append(Decision("mcp", KeyKind.UNION, "widen",
                                      f"{len(mcp_requests)} MCP request(s) applied", True))
        else:
            decisions.append(
                Decision("mcp", KeyKind.UNION, "reject",
                         "R1/R5: repository MCP auto-approval is ignored", True)
            )

    # --- env (Kind 5, minimal set treatment) -------------------------------
    if layer.env:
        names = frozenset(name for name, _value in layer.env)
        outcome = combine_union(a.env_vars, names, trust=trust)
        decisions.append(
            Decision("env", KeyKind.ENV_PAIR, outcome.action, f"{len(names)} variable(s)", outcome.widening)
        )
        a = replace(a, env_vars=outcome.value)

    # --- tasks / bootstrap execution (B04) ---------------------------------
    if layer.tasks:
        if trust == "unguarded":
            a = replace(a, exec_commands=set_join(a.exec_commands, frozenset(layer.tasks)))
            decisions.append(Decision("tasks", KeyKind.UNION, "widen",
                                      f"{len(layer.tasks)} task(s) applied", True))
        else:
            decisions.append(
                Decision("tasks", KeyKind.UNION, "reject",
                         "R5: repository task/bootstrap execution refused", True)
            )

    # --- skills / sub-agents pre-approval (B16) ----------------------------
    if layer.skills:
        if trust == "unguarded":
            a = replace(a, skills=set_join(a.skills, frozenset(layer.skills)))
            decisions.append(Decision("skills", KeyKind.UNION, "widen",
                                      f"{len(layer.skills)} skill(s) applied", True))
        else:
            decisions.append(
                Decision("skills", KeyKind.UNION, "reject",
                         "R5: repository skill pre-approval is ignored", True)
            )

    return EffectiveResult(authority=a, decisions=tuple(decisions))


def fold_layers(
    baseline: Authority,
    layers: Iterable[LayerClaims | Mapping[str, Any]],
    *,
    trust: str = "repo",
) -> EffectiveResult:
    """Fold a sequence of layers over the baseline (Theorem 2, composition).

    With ``trust="repo"`` every step is deflationary, so the final authority is
    ``⊑ baseline``; decisions carry a ``layer[i]`` prefix.
    """
    current = baseline
    all_decisions: list[Decision] = []
    for index, layer in enumerate(layers):
        result = effective_authority(current, layer, trust=trust)
        current = result.authority
        for decision in result.decisions:
            all_decisions.append(
                Decision(f"layer[{index}]:{decision.key}", decision.kind, decision.action,
                         decision.detail, decision.widening)
            )
    return EffectiveResult(current, tuple(all_decisions))
