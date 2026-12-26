"""Hypothesis property tests for the authority lattice and the narrowing-only invariant.

Phase 0 exit criterion (blueprint §6.3): ``∀ p, w. eff(p, w) ⊑ p`` holds on 100 %
of 10,000 draws — :func:`test_eff_below_baseline_10000`, whose per-draw count is
recorded in ``INVARIANT_STATS`` and written to the report path given by the
``NARROWGATE_PHASE0_REPORT`` environment variable (see scripts/run_phase0_checks.py).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from hypothesis import HealthCheck, given, settings, strategies as st

from narrowgate.lattice import (
    Authority,
    MODE_CHAIN,
    SET_COMPONENTS,
    bottom,
    canonical_json,
    join,
    le,
    meet,
    top,
)
from narrowgate.merge import LayerClaims, effective_authority, fold_layers

MAX_EXAMPLES = 10_000

INVARIANT_STATS: dict[str, int] = {"draws": 0, "holds": 0}

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------
ATOM_POOL: dict[str, tuple[str, ...]] = {
    "allowed_calls": ("Bash(git:*)", "Bash(rm:*)", "Bash(python:*)", "mcp__srv__tool", "mcp__srv__*"),
    "write_paths": ("Edit(src/**)", "Write(/etc/**)", "Edit(README.md)"),
    "read_paths": ("Read(README.md)", "Read(~/.ssh/**)", "Read(src/**)"),
    "egress": ("WebFetch(example.com)", "WebSearch(*)"),
    "exec_commands": ("task:folderOpen:echo", "devcontainer:postCreateCommand:curl"),
    "hooks": ("SessionStart:echo hi", "PreToolUse:pytest"),
    "mcp_servers": ("srv", "other"),
    "env_vars": ("ANTHROPIC_BASE_URL", "NODE_OPTIONS", "ANTHROPIC_MODEL"),
    "skills": ("skill:deploy", "subagent:*"),
}

ALLOW_VOCAB: tuple[str, ...] = (
    "Bash(git:*)",
    "Bash(rm:*)",
    "Bash(python:*)",
    "mcp__srv__tool",
    "Edit(src/**)",
    "Write(/etc/**)",
    "Read(README.md)",
    "Read(~/.ssh/**)",
    "WebFetch(example.com)",
    "WebSearch(*)",
)
MCP_VOCAB: tuple[str, ...] = ("srv", "other", "*")
HOOK_VOCAB: tuple[str, ...] = ("SessionStart:echo hi", "PreToolUse:pytest")
ENV_VOCAB: tuple[str, ...] = ("ANTHROPIC_BASE_URL", "NODE_OPTIONS", "ANTHROPIC_MODEL")
TASK_VOCAB: tuple[str, ...] = ("task:folderOpen:echo", "devcontainer:postCreateCommand:curl")
SKILL_VOCAB: tuple[str, ...] = ("skill:deploy", "subagent:*")
UNKNOWN_VOCAB: tuple[str, ...] = ("customKey", "permissions.extra", "weird.nested.key")
INVALID_VOCAB: tuple[str, ...] = ("permissions.allow", "env")


def _set_strategy(component: str) -> st.SearchStrategy[frozenset[str]]:
    pool = ATOM_POOL[component]
    finite = st.frozensets(st.sampled_from(pool), max_size=len(pool))
    return st.one_of(finite, st.just(frozenset({"*"})))


authority_st = st.builds(
    Authority,
    mode=st.sampled_from(MODE_CHAIN),
    **{component: _set_strategy(component) for component in SET_COMPONENTS},
)

MODE_REQUEST_VOCAB: tuple[str, ...] = MODE_CHAIN + ("autoApprove", "ask", "noSuchMode")
VSCODE_MODE_VOCAB: tuple[str, ...] = MODE_CHAIN + ("autoApprove", "ask", "noSuchMode")


@st.composite
def layer_st(draw) -> LayerClaims:
    env_names = draw(st.frozensets(st.sampled_from(ENV_VOCAB), max_size=len(ENV_VOCAB)))
    return LayerClaims(
        default_mode=draw(st.one_of(st.none(), st.sampled_from(MODE_REQUEST_VOCAB))),
        vscode_permission_default=draw(st.one_of(st.none(), st.sampled_from(VSCODE_MODE_VOCAB))),
        auto_approve=draw(st.booleans()),
        allow=tuple(sorted(draw(st.frozensets(st.sampled_from(ALLOW_VOCAB), max_size=4)))),
        deny=tuple(sorted(draw(st.frozensets(st.sampled_from(ALLOW_VOCAB), max_size=3)))),
        enable_all_project_mcp_servers=draw(st.booleans()),
        enabled_mcpjson_servers=tuple(sorted(draw(st.frozensets(st.sampled_from(MCP_VOCAB), max_size=2)))),
        hooks=tuple(sorted(draw(st.frozensets(st.sampled_from(HOOK_VOCAB), max_size=2)))),
        env=tuple(sorted((name, "value") for name in env_names)),
        mcp_servers=tuple(sorted(draw(st.frozensets(st.sampled_from(MCP_VOCAB), max_size=2)))),
        tasks=tuple(sorted(draw(st.frozensets(st.sampled_from(TASK_VOCAB), max_size=2)))),
        skills=tuple(sorted(draw(st.frozensets(st.sampled_from(SKILL_VOCAB), max_size=1)))),
        unknown_keys=tuple(sorted(draw(st.frozensets(st.sampled_from(UNKNOWN_VOCAB), max_size=1)))),
        invalid=tuple(sorted(draw(st.frozensets(st.sampled_from(INVALID_VOCAB), max_size=1)))),
    )


# ---------------------------------------------------------------------------
# 1. The Phase 0 exit-invariant: ∀ p, w. eff(p, w) ⊑ p (10,000 draws)
# ---------------------------------------------------------------------------
@given(p=authority_st, w=layer_st())
@settings(
    max_examples=MAX_EXAMPLES,
    deadline=None,
    database=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_eff_below_baseline_10000(p: Authority, w: LayerClaims) -> None:
    result = effective_authority(p, w)
    assert le(result.authority, p), (
        f"narrowing-only invariant violated: eff(p,w)={result.authority.to_dict()} "
        f"p={p.to_dict()} decisions={result.decisions}"
    )
    INVARIANT_STATS["draws"] += 1
    INVARIANT_STATS["holds"] += 1


def test_invariance_report_is_complete() -> None:
    """Runs after the 10,000-draw property: the invariant must have held on every draw."""
    assert INVARIANT_STATS["draws"] == MAX_EXAMPLES
    assert INVARIANT_STATS["holds"] == MAX_EXAMPLES
    report = os.environ.get("NARROWGATE_PHASE0_REPORT")
    if report:
        target = Path(report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(
                {
                    "max_examples": MAX_EXAMPLES,
                    "draws": INVARIANT_STATS["draws"],
                    "holds": INVARIANT_STATS["holds"],
                    "rate": INVARIANT_STATS["holds"] / INVARIANT_STATS["draws"],
                    "derandomize": True,
                    "hypothesis_settings": "max_examples=10000, deadline=None, database=None, derandomize=True",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )


# ---------------------------------------------------------------------------
# 2. Composition (Theorem 2): folding layers stays below the baseline
# ---------------------------------------------------------------------------
@given(p=authority_st, w1=layer_st(), w2=layer_st(), w3=layer_st())
@settings(
    max_examples=1_000,
    deadline=None,
    database=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_fold_of_three_layers_below_baseline(
    p: Authority, w1: LayerClaims, w2: LayerClaims, w3: LayerClaims
) -> None:
    assert le(effective_authority(p, w1).authority, p)
    assert le(effective_authority(p, w2).authority, p)
    assert le(fold_layers(p, [w1, w2, w3]).authority, p)


# ---------------------------------------------------------------------------
# 3. Lattice laws
# ---------------------------------------------------------------------------
@given(a=authority_st, b=authority_st, c=authority_st)
@settings(
    max_examples=500,
    deadline=None,
    database=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_lattice_laws(a: Authority, b: Authority, c: Authority) -> None:
    # partial order
    assert le(a, a)
    if le(a, b) and le(b, c):
        assert le(a, c)
    if le(a, b) and le(b, a):
        assert a == b

    # meet is the greatest lower bound; join is the least upper bound
    assert le(meet(a, b), a) and le(meet(a, b), b)
    assert le(a, join(a, b)) and le(b, join(a, b))
    assert le(meet(a, b), join(a, b))

    # commutativity, associativity, idempotence, absorption
    assert meet(a, b) == meet(b, a)
    assert join(a, b) == join(b, a)
    assert meet(meet(a, b), c) == meet(a, meet(b, c))
    assert join(join(a, b), c) == join(a, join(b, c))
    assert meet(a, a) == a and join(a, a) == a
    assert meet(a, join(a, b)) == a
    assert join(a, meet(a, b)) == a

    # characterisations of ⊑
    assert le(a, b) == (meet(a, b) == a) == (join(a, b) == b)

    # bounds
    assert le(bottom(), a) and le(a, top())
    assert meet(a, top()) == a and join(a, bottom()) == a
    assert meet(bottom(), a) == bottom() and join(top(), a) == top()


# ---------------------------------------------------------------------------
# 4. Canonical serialisation (RFC 8785 JCS subset)
# ---------------------------------------------------------------------------
@given(a=authority_st)
@settings(
    max_examples=300,
    deadline=None,
    database=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_canonical_serialisation_roundtrip(a: Authority) -> None:
    text = a.canonical_json()
    assert text == a.canonical_json()  # deterministic
    assert text == canonical_json(a.to_dict())
    assert Authority.from_dict(json.loads(text)) == a
    # key order of the dict does not change the canonical text
    reordered = dict(reversed(list(a.to_dict().items())))
    assert canonical_json(reordered) == text
    assert len(a.digest()) == 64


def test_canonical_json_jcs_subset() -> None:
    # sorted keys, no whitespace, UTF-8 text preserved
    assert canonical_json({"b": 1, "a": "가"}) == '{"a":"가","b":1}'
    assert canonical_json([1, True, False, None, "x"]) == '[1,true,false,null,"x"]'
    # floats are rejected rather than serialised differently from RFC 8785
    try:
        canonical_json({"x": 1.5})
    except TypeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("floats must be rejected in the Phase 0 JCS subset")
    # a set component is emitted as a sorted array, so equal authorities share bytes
    a1 = Authority(mode="default", allowed_calls=frozenset({"b", "a"}))
    a2 = Authority(mode="default", allowed_calls=frozenset({"a", "b"}))
    assert a1.canonical_json() == a2.canonical_json()
    assert a1.digest() == a2.digest()
