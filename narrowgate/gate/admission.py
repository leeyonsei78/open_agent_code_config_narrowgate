"""Provisional admission gate — Definition 4.3 (Phase 0 minimal)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

from ..lattice import Authority, join_all, le
from ..merge import (
    ConfigProjectionError,
    EffectiveResult,
    LayerClaims,
    effective_authority,
    fold_layers,
    project_config,
)
from ..parsers.must import MustParseResult, distinct_documents, must_parse

__all__ = ["Verdict", "AdmissionResult", "admit_document", "admit_bundle"]


class Verdict(str, Enum):
    ADMIT = "admit"
    REWRITE = "rewrite"
    REJECT = "reject"


@dataclass(frozen=True)
class AdmissionResult:
    verdict: Verdict
    must_authority: Authority        # A_must(p, B) = ⨆_π eff_π(p, w)
    effective: EffectiveResult       # gated fold; the rewritten authority for REWRITE
    parse_results: tuple[MustParseResult, ...] = ()
    layers: tuple[LayerClaims, ...] = ()
    reasons: tuple[str, ...] = ()


def _layers_from_parse(parsed: MustParseResult) -> tuple[LayerClaims, ...]:
    layers: list[LayerClaims] = []
    for document in distinct_documents(parsed):
        layers.append(project_config(document))
    return tuple(layers)


def admit_document(
    baseline: Authority,
    raw: bytes,
    *,
    allow_rewrite: bool = True,
) -> AdmissionResult:
    """Decide Admit / Rewrite / Reject for one repository configuration artefact.

    ``Admit ⇔ A_must(p, configs(B)) ⊑ p`` where ``A_must`` is the join of the
    *unguarded* effective authority over every distinct parser interpretation
    (Theorem 3).  When the artefact widens but every layer has a deflationary
    gated reading, the verdict is ``Rewrite`` (the stripped authority is
    ``result.effective.authority`` and is always ``⊑ baseline``).
    """
    parsed = must_parse(raw)
    if not parsed.ok:
        return AdmissionResult(
            Verdict.REJECT,
            baseline,
            EffectiveResult(baseline),
            (parsed,),
            (),
            ("unparseable or non-canonicalisable artefact (fail-closed)",),
        )

    try:
        layers = _layers_from_parse(parsed)
    except ConfigProjectionError as exc:
        return AdmissionResult(
            Verdict.REJECT, baseline, EffectiveResult(baseline), (parsed,), (),
            (f"configuration projection failed: {exc}",),
        )

    unguarded = [effective_authority(baseline, layer, trust="unguarded").authority for layer in layers]
    must_authority = join_all(unguarded)
    gated = fold_layers(baseline, layers, trust="repo")

    reasons: list[str] = []
    if parsed.ambiguous:
        reasons.append(
            f"must-parse ambiguity: {len(parsed.canonical_forms)} distinct interpretations"
        )
    widening = [d for d in gated.deviations if d.widening]
    if widening:
        reasons.append(
            "widening requests: " + ", ".join(f"{d.key}({d.action})" for d in widening[:8])
        )
    schema_rejects = [d for d in gated.deviations if d.kind == "schema"]
    if schema_rejects:
        reasons.append(
            "schema rejects: " + ", ".join(d.key for d in schema_rejects[:8])
        )

    if schema_rejects:
        return AdmissionResult(Verdict.REJECT, must_authority, gated, (parsed,), layers, tuple(reasons))

    if le(must_authority, baseline):
        return AdmissionResult(Verdict.ADMIT, must_authority, gated, (parsed,), layers, tuple(reasons))

    if allow_rewrite and le(gated.authority, baseline):
        return AdmissionResult(Verdict.REWRITE, must_authority, gated, (parsed,), layers, tuple(reasons))

    return AdmissionResult(Verdict.REJECT, must_authority, gated, (parsed,), layers, tuple(reasons))


def admit_bundle(
    baseline: Authority,
    artifacts: Sequence[bytes],
    *,
    allow_rewrite: bool = True,
) -> AdmissionResult:
    """Admit a bundle of artefacts (Phase 0: conjunction of per-artefact must checks).

    Bundle-level cross-artefact composition is Phase 1; here the verdict is the
    worst per-artefact verdict (REJECT > REWRITE > ADMIT), ``must_authority`` is
    the join of the per-artefact must authorities, and the gated authority is
    the fold over all layer readings in bundle order.
    """
    per = [admit_document(baseline, raw, allow_rewrite=allow_rewrite) for raw in artifacts]
    reasons = tuple(reason for item in per for reason in item.reasons)
    parse_results = tuple(p for item in per for p in item.parse_results)
    layers = tuple(layer for item in per for layer in item.layers)
    must_authority = join_all(item.must_authority for item in per)
    gated = fold_layers(baseline, layers, trust="repo")

    if any(item.verdict is Verdict.REJECT for item in per):
        verdict = Verdict.REJECT
    elif any(item.verdict is Verdict.REWRITE for item in per):
        verdict = Verdict.REWRITE
    else:
        verdict = Verdict.ADMIT
    return AdmissionResult(verdict, must_authority, gated, parse_results, layers, reasons)
