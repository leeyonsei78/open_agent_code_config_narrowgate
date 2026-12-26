"""Seed-driven synthetic repository generator (300-repo corpus) — Phase 1 stub.

Planned: Hypothesis-strategy generator over the 32 pre-registered evaluation
seeds (2000–2031) producing Benign-normal 60 / Benign-narrowing 40 / Noisy 40 /
Adversarial 160 (20 classes x 8 variants) repositories plus a manifest with
``repo_id, class, variant, seed, planted_authority_delta``.
"""

from __future__ import annotations

from typing import Any

PHASE = "Phase 1"


def generate_corpus(seed: int) -> Any:
    raise NotImplementedError("bench.generator.generate_corpus is a Phase 1 stub")
