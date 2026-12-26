"""narrowgate — Phase 1 reference implementation of the narrowing-only configuration
trust contract for AI coding agents.

The package name is ``narrowgate`` (the repository is
``leeyonsei78/open_agent_code_config_narrowgate``).  Phase 1 contains the complete gate: the
authority lattice (:mod:`narrowgate.lattice`), the semantic closure of permission rules
(:mod:`narrowgate.closure`), the must-semantics parsers (:mod:`narrowgate.parsers`), the
narrowing-only merge (:mod:`narrowgate.merge`), the closed-world bundle enumeration
(:mod:`narrowgate.artifacts`), the admission gate / runtime re-verification / rule registry
(:mod:`narrowgate.gate`), content-bound attestation with HMAC / Ed25519
(:mod:`narrowgate.attest`), baseline policies (:mod:`narrowgate.policy`) and the
``narrowgate admit|scan|verify|explain`` CLI (:mod:`narrowgate.cli`).

The Track 1 synthetic benchmark lives in :mod:`bench` (generator, two independent oracles,
baselines B0–B4 + ablations, mutators, runner).
"""

from __future__ import annotations

__version__ = "0.2.0"
__all__ = ["__version__"]
