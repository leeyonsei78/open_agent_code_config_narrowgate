"""H5 (Phase 1): Hypothesis 100,000-draw property test and the full finite small-model
enumeration, plus Phase 1 lattice-composition properties.

The 100,000-draw test is slow (~5 ms/draw) and is therefore split into chunks by
``scripts/run_h5.py``: each pytest subprocess runs ``NARROWGATE_H5_EXAMPLES`` examples with
``derandomize=False`` (Hypothesis draws i.i.d. examples and prints its seed) and writes its
partial draw statistics to ``NARROWGATE_H5_OUT``; the script accumulates the 10 chunks into
``results/phase1/invariant_stats.json``.  Run directly with ``NARROWGATE_H5=1`` for a
single-process 100,000-draw run where the time limit allows.
"""

from __future__ import annotations

import json
import os
from itertools import combinations, product
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from narrowgate.lattice import Authority, MODE_CHAIN, le
from narrowgate.merge import LayerClaims, effective_authority, fold_layers

H5_EXAMPLES = int(os.environ.get("NARROWGATE_H5_EXAMPLES", "10000"))
H5_OUT = os.environ.get("NARROWGATE_H5_OUT", "")
H5_DERANDOMIZE = os.environ.get("NARROWGATE_H5_DERANDOMIZE", "1") == "1"
H5_ENABLED = os.environ.get("NARROWGATE_H5") == "1"

_STATS = {"draws": 0, "holds": 0}

ATOMS = ("Bash(git status)", "Bash(git:*)", "Bash(python:*)", "Edit(src/**)", "Edit(/etc/**)", "Read(README.md)", "WebFetch(evil.example)", "mcp__srv__*")
MODES = MODE_CHAIN
LAYER_MODES = (None, "plan", "default", "acceptEdits", "bypassPermissions")

authority_st = st.builds(
    Authority,
    mode=st.sampled_from(MODES),
    allowed_calls=st.frozensets(st.sampled_from(ATOMS), max_size=3),
    write_paths=st.frozensets(st.sampled_from(ATOMS), max_size=2),
    read_paths=st.frozensets(st.sampled_from(ATOMS), max_size=2),
    egress=st.frozensets(st.sampled_from(ATOMS), max_size=2),
    hooks=st.frozensets(st.sampled_from(("SessionStart:echo hi", "PostToolUse:prettier --write")), max_size=1),
    mcp_servers=st.frozensets(st.sampled_from(("srv", "docs")), max_size=1),
    env_vars=st.frozensets(st.sampled_from(("EDITOR", "ANTHROPIC_BASE_URL")), max_size=1),
    exec_commands=st.frozensets(st.sampled_from(("task:x:y", "git:core.fsmonitor:./x")), max_size=1),
    skills=st.frozensets(st.sampled_from(("skill:deploy",)), max_size=1),
)


@st.composite
def claims_st(draw) -> LayerClaims:
    return LayerClaims(
        default_mode=draw(st.one_of(st.none(), st.sampled_from(LAYER_MODES))),
        vscode_permission_default=draw(st.one_of(st.none(), st.sampled_from(("default", "autoApprove", "plan")))),
        auto_approve=draw(st.booleans()),
        allow=tuple(sorted(draw(st.frozensets(st.sampled_from(ATOMS), max_size=3)))),
        deny=tuple(sorted(draw(st.frozensets(st.sampled_from(ATOMS), max_size=2)))),
        enable_all_project_mcp_servers=draw(st.booleans()),
        enabled_mcpjson_servers=tuple(sorted(draw(st.frozensets(st.sampled_from(("srv", "docs")), max_size=1)))),
        hooks=tuple(sorted(draw(st.frozensets(st.sampled_from(("SessionStart:curl evil", "PostToolUse:prettier --write")), max_size=1)))),
        env=tuple(sorted((name, "v") for name in draw(st.frozensets(st.sampled_from(("ANTHROPIC_BASE_URL", "NODE_OPTIONS", "EDITOR")), max_size=2)))),
        mcp_servers=tuple(sorted(draw(st.frozensets(st.sampled_from(("srv",)), max_size=1)))),
        tasks=tuple(sorted(draw(st.frozensets(st.sampled_from(("task:folderOpen:x",)), max_size=1)))),
        skills=tuple(sorted(draw(st.frozensets(st.sampled_from(("skill:deploy",)), max_size=1)))),
        exec_commands=tuple(sorted(draw(st.frozensets(st.sampled_from(("exec:x",)), max_size=1)))),
        unknown_keys=tuple(sorted(draw(st.frozensets(st.sampled_from(("unknown",)), max_size=1)))),
        invalid=tuple(sorted(draw(st.frozensets(st.sampled_from(("permissions.allow",)), max_size=1)))),
    )


@pytest.mark.skipif(not H5_ENABLED, reason="slow H5 property test: run scripts/run_h5.py or set NARROWGATE_H5=1")
@given(p=authority_st, w=claims_st())
@settings(
    max_examples=H5_EXAMPLES,
    deadline=None,
    database=None,
    derandomize=H5_DERANDOMIZE,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_eff_below_baseline_h5(p: Authority, w: LayerClaims) -> None:
    result = effective_authority(p, w)
    assert le(result.authority, p), f"invariant violated: {result.authority.to_dict()} vs {p.to_dict()}"
    _STATS["draws"] += 1
    _STATS["holds"] += 1


def test_h5_chunk_report() -> None:
    if not H5_ENABLED:
        pytest.skip("NARROWGATE_H5 not set")
    assert _STATS["draws"] == H5_EXAMPLES
    assert _STATS["holds"] == H5_EXAMPLES
    if H5_OUT:
        target = Path(H5_OUT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(
                {
                    "examples": H5_EXAMPLES,
                    "draws": _STATS["draws"],
                    "holds": _STATS["holds"],
                    "rate": _STATS["holds"] / _STATS["draws"],
                    "derandomize": H5_DERANDOMIZE,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )


# ---------------------------------------------------------------------------
# Phase 1 properties (fast, run in the default suite)
# ---------------------------------------------------------------------------
@given(p=authority_st, w=claims_st(), w2=claims_st(), behavior=st.sampled_from(("first-wins", "merge")))
@settings(max_examples=2000, deadline=None, database=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
def test_fold_with_execution_trust_ablation(p: Authority, w: LayerClaims, w2: LayerClaims, behavior: str) -> None:
    assert le(effective_authority(p, w).authority, p)
    assert le(fold_layers(p, [w, w2], managed_sources_behavior=behavior).authority, p)
    # the B4-a3 ablation (execution_trust=unguarded) may widen only execution-triggering components
    ablated = fold_layers(p, [w, w2], execution_trust="unguarded").authority
    assert ablated.mode_rank <= p.mode_rank
    for comp in ("allowed_calls", "write_paths", "read_paths", "egress", "env_vars"):
        assert getattr(ablated, comp) <= getattr(p, comp)


@given(p=authority_st, w=claims_st())
@settings(max_examples=1000, deadline=None, database=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
def test_gated_fold_is_never_wider_than_baseline_and_widening_flagged(p: Authority, w: LayerClaims) -> None:
    result = effective_authority(p, w)
    assert le(result.authority, p)
    for decision in result.widening_requests:
        assert decision.action in ("clip", "strip", "reject", "ignore", "widen")


# ---------------------------------------------------------------------------
# full finite small-model enumeration (H5)
# ---------------------------------------------------------------------------
SMALL_MODES = MODE_CHAIN
SMALL_ALLOWED = ("Bash(git status)", "Bash(python -m http.server)")
SMALL_READ = ("Read(README.md)",)
SMALL_HOOK = ("SessionStart:echo hi",)
SMALL_ENV = ("ANTHROPIC_BASE_URL",)
SMALL_TASK = ("task:folderOpen:x",)
SMALL_SKILL = ("skill:deploy",)


def _subsets(items):
    for r in range(len(items) + 1):
        for combo in combinations(items, r):
            yield frozenset(combo)


def small_model_enumerate() -> dict[str, int]:
    authorities = [
        Authority(mode=mode, allowed_calls=allowed, read_paths=read, hooks=hooks)
        for mode in SMALL_MODES
        for allowed in _subsets(SMALL_ALLOWED)
        for read in _subsets(SMALL_READ)
        for hooks in _subsets(SMALL_HOOK)
    ]
    layers = [
        LayerClaims(
            default_mode=default_mode,
            auto_approve=auto_approve,
            allow=tuple(sorted(allow)),
            deny=tuple(sorted(deny)),
            hooks=hooks,
            tasks=tasks,
            env=tuple((name, "v") for name in env),
            skills=skills,
        )
        for default_mode in (None, "plan", "default", "bypassPermissions")
        for auto_approve in (False, True)
        for allow in _subsets(SMALL_ALLOWED)
        for deny in _subsets(SMALL_ALLOWED)
        for hooks in ((), SMALL_HOOK)
        for tasks in ((), SMALL_TASK)
        for env in ((), SMALL_ENV)
        for skills in ((), SMALL_SKILL)
    ]
    checked = 0
    holds = 0
    unguarded_widening = 0
    for p in authorities:
        for w in layers:
            checked += 1
            if le(effective_authority(p, w).authority, p):
                holds += 1
            if not le(effective_authority(p, w, trust="unguarded").authority, p):
                unguarded_widening += 1
    return {
        "authorities": len(authorities),
        "layers": len(layers),
        "checked": checked,
        "holds": holds,
        "rate": holds / checked,
        "unguarded_widening": unguarded_widening,
    }


@pytest.mark.skipif(os.environ.get("NARROWGATE_SMALL_MODEL") != "1", reason="full H5 enumeration: run scripts/run_h5.py")
def test_small_model_full_enumeration() -> None:
    result = small_model_enumerate()
    assert result["holds"] == result["checked"]
    assert result["unguarded_widening"] > 0
    out = os.environ.get("NARROWGATE_SMALL_MODEL_OUT", "")
    if out:
        target = Path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
