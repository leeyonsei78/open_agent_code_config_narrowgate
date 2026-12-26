"""Finite small-model enumeration (boundary cases) for the narrowing-only invariant."""

from __future__ import annotations

from itertools import combinations, product

from narrowgate.lattice import Authority, MODE_CHAIN, le
from narrowgate.merge import LayerClaims, effective_authority

SMALL_MODES: tuple[str, ...] = ("plan", "default", "bypassPermissions")
SMALL_ATOMS: tuple[str, ...] = ("Bash(git:*)", "Bash(rm:*)")


def _subsets(items: tuple[str, ...]):
    for r in range(len(items) + 1):
        for combo in combinations(items, r):
            yield frozenset(combo)


def _authorities():
    for mode in SMALL_MODES:
        for allowed in _subsets(SMALL_ATOMS):
            yield Authority(mode=mode, allowed_calls=allowed)


def _layers():
    mode_requests = (None, "plan", "bypassPermissions")
    for default_mode, allow, deny, hook, auto in product(
        mode_requests,
        list(_subsets(SMALL_ATOMS)),
        list(_subsets(SMALL_ATOMS)),
        ((), ("SessionStart:echo hi",)),
        (False, True),
    ):
        yield LayerClaims(
            default_mode=default_mode,
            allow=tuple(sorted(allow)),
            deny=tuple(sorted(deny)),
            hooks=hook,
            auto_approve=auto,
        )


def test_small_model_exhaustive_narrowing_only_invariant() -> None:
    checked = 0
    unguarded_widening = 0
    for p in _authorities():
        for w in _layers():
            gated = effective_authority(p, w).authority
            assert le(gated, p), f"invariant violated for p={p.to_dict()} w={w}"
            checked += 1
            if not le(effective_authority(p, w, trust="unguarded").authority, p):
                unguarded_widening += 1
    assert checked == len(SMALL_MODES) * (2 ** len(SMALL_ATOMS)) * 3 * 4 * 4 * 2 * 2
    # the guarded invariant is not vacuous: the unguarded semantics does widen
    assert unguarded_widening > 0
