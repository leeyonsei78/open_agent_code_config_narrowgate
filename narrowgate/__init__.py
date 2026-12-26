"""narrowgate — Phase 0 reference implementation of the narrowing-only configuration
trust contract for AI coding agents.

The package name is ``narrowgate`` (the repository is ``leeyonsei78/narrowgate``).
Phase 0 contains only the minimal formal core: the authority lattice
(:mod:`narrowgate.lattice`), the must-semantics parser
(:mod:`narrowgate.parsers.must`), the narrowing-only merge
(:mod:`narrowgate.merge`), a provisional admission gate
(:mod:`narrowgate.gate.admission`), and content-bound re-verification primitives
(:mod:`narrowgate.gate.runtime`, :mod:`narrowgate.attest.manifest`).

Everything else in the blueprint architecture tree is a documented stub (Phase 1).
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__"]
