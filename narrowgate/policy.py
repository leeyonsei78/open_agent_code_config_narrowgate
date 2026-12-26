"""Operator baseline policies ``p`` (Phase 1).

The three baseline policies live as data in
``docs/spec_snapshot/phase1_model_parameters.json`` → ``baselines``: ``moderate`` (the
primary baseline used for H1–H5), ``lenient`` and ``strict`` (sensitivity analysis only).

``baseline(name)`` builds the :class:`narrowgate.lattice.Authority` by expanding every
operator allow rule through the semantic closure (:mod:`narrowgate.closure`); hooks, MCP
servers, environment variables, exec commands and skills are exact sets (operator-approved
sandboxed allowances).
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from .closure import route_and_expand
from .lattice import Authority
from .params import get as _param
from .params import parameters_digest

__all__ = [
    "BASELINE_NAMES",
    "baseline_spec",
    "baseline",
    "baseline_digest",
    "policy_digest",
    "baseline_spec_dict",
]

BASELINE_NAMES: tuple[str, ...] = ("moderate", "lenient", "strict")


def baseline_spec_dict(name: str = "moderate") -> dict[str, Any]:
    """Plain JSON-serialisable baseline spec (passed to the independent oracles as data)."""
    table = _param("baselines") or {}
    if name not in table:
        raise KeyError(f"unknown baseline {name!r}")
    return dict(table[name])


@lru_cache(maxsize=8)
def baseline(name: str = "moderate") -> Authority:
    spec = baseline_spec_dict(name)
    routed = route_and_expand(spec.get("allow_rules", []))
    return Authority(
        mode=str(spec.get("mode", "default")),
        allowed_calls=routed.get("allowed_calls", frozenset()),
        write_paths=routed.get("write_paths", frozenset()),
        read_paths=routed.get("read_paths", frozenset()),
        egress=routed.get("egress", frozenset()),
        exec_commands=frozenset(spec.get("exec_commands", [])),
        hooks=frozenset(spec.get("hooks", [])),
        mcp_servers=frozenset(spec.get("mcp_servers", [])),
        env_vars=frozenset(spec.get("env_vars", [])),
        skills=frozenset(spec.get("skills", [])),
    )


def baseline_spec(name: str = "moderate") -> dict[str, Any]:
    return baseline_spec_dict(name)


def baseline_digest(name: str = "moderate") -> str:
    return baseline(name).digest()


def policy_digest(name: str = "moderate") -> str:
    """Digest of the policy (baseline authority + model parameters file)."""
    import hashlib

    payload = f"{baseline_digest(name)}:{parameters_digest()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
