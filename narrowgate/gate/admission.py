"""Admission gate — Definition 4.3 (Phase 1: full bundle gate + Phase 0 API kept).

Phase 1 entry point: :func:`admit_bundle_full` (alias :func:`admit_repository`) evaluates a
closed-world bundle enumeration of a repository against an operator baseline:

    Admit(B)   ⇔  A_must(p, configs(B)) ⊑ p            (and no structural/schema issue)
    Rewrite(B) ⇔  widening exists, the gated authority is ⊑ p, rewrite allowed
    Reject(B)  ⇔  structural issue (R8/R9), unparseable artefact, schema reject,
                  or widening when rewrite is disallowed  (quarantine)

``A_must`` joins, over every artefact and every distinct parser dialect interpretation, the
*unguarded* effective authority (Theorem 3); the gated authority folds the same layers with
the deflationary repository-layer operators (Theorem 1–2).  The gate never executes bundle
code (static judgement only).

The Phase 0 single-document API (:func:`admit_document`, :func:`admit_bundle`) is kept
unchanged for the Phase 0 tests.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Sequence

from ..artifacts import BundleEnumeration, BundleEntry, enumerate_bundle
from ..attest.manifest import (
    GATE_VERSION,
    HARNESS_VERSION,
    PARSER_VERSION,
    AdmissionRecord,
    ArtifactRecord,
)
from ..lattice import Authority, bottom, join, join_all, le
from ..merge import (
    ConfigProjectionError,
    Decision,
    EffectiveResult,
    LayerClaims,
    effective_authority,
    fold_layers,
    project_artifact,
    project_config,
)
from ..parsers.dialects import ArtifactParseResult, canonical_doc, must_parse_artifact
from ..parsers.must import MustParseResult, distinct_documents, must_parse
from ..policy import baseline as default_baseline
from ..policy import policy_digest

__all__ = [
    "Verdict",
    "AdmissionResult",
    "BundleAdmission",
    "admit_document",
    "admit_bundle",
    "admit_bundle_full",
    "admit_repository",
    "admission_record",
]


class Verdict(str, Enum):
    ADMIT = "admit"
    REWRITE = "rewrite"
    REJECT = "reject"   # quarantine


@dataclass(frozen=True)
class AdmissionResult:
    verdict: Verdict
    must_authority: Authority        # A_must(p, B) = ⨆_π eff_π(p, w)
    effective: EffectiveResult       # gated fold; the rewritten authority for REWRITE
    parse_results: tuple[MustParseResult, ...] = ()
    layers: tuple[LayerClaims, ...] = ()
    reasons: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Phase 1: full bundle admission
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BundleAdmission:
    verdict: Verdict
    baseline_name: str
    must_authority: Authority
    gated: EffectiveResult
    enumeration: BundleEnumeration
    reasons: tuple[str, ...] = ()
    structural_issues: tuple[str, ...] = ()
    parse_failures: tuple[str, ...] = ()
    schema_rejects: tuple[str, ...] = ()
    widening: tuple[str, ...] = ()
    ambiguous: tuple[str, ...] = ()
    artifact_summary: tuple[tuple[str, str], ...] = ()   # (path, artifact_type)
    parse_results: tuple[ArtifactParseResult, ...] = ()

    @property
    def admitted(self) -> bool:
        return self.verdict is Verdict.ADMIT

    @property
    def blocked(self) -> bool:
        return self.verdict is not Verdict.ADMIT

    @property
    def cap(self) -> Authority:
        return self.gated.authority


def _layer_sort_key(pair: tuple[BundleEntry, LayerClaims]) -> tuple[int, str]:
    entry, layer = pair
    return (0 if layer.source_role == "project_local" else 1, entry.path)


def admit_bundle_full(
    baseline: Authority,
    root: str | None = None,
    *,
    enumeration: BundleEnumeration | None = None,
    allow_rewrite: bool = True,
    baseline_name: str = "",
    skip_structural_issues: bool = False,
    dialects: Sequence[Mapping[str, Any]] | None = None,
    execution_trust: str = "repo",
    denylist_only: bool = False,
    denylist_regex: Sequence[Any] | None = None,
) -> BundleAdmission:
    """Admit / Rewrite / Reject a repository bundle (closed-world enumeration).

    The optional keyword switches exist only for the ablation baselines (B4-a1…a4):
    ``dialects`` restricts the must-parser to a single dialect (a1), ``skip_structural_issues``
    drops symlink entries and structural failures (a2), ``execution_trust="unguarded"`` removes
    the provenance/sandbox policy (a3) and ``denylist_only`` replaces the lattice decision by a
    key-name denylist while keeping allow lists (a4).
    """
    import re as _re

    if enumeration is None:
        if root is None:
            raise ValueError("admit_bundle_full needs a root path or an enumeration")
        enumeration = enumerate_bundle(root)

    structural = tuple(enumeration.issues) if not skip_structural_issues else ()

    must_authority: Authority = bottom()
    layers: list[tuple[BundleEntry, LayerClaims]] = []
    parse_failures: list[str] = []
    schema_rejects: list[str] = []
    ambiguous: list[str] = []
    parse_results: list[ArtifactParseResult] = []
    denylist_hits: list[str] = []

    for entry in enumeration.artifacts():
        if entry.kind == "symlink" and skip_structural_issues:
            continue
        raw = entry.data if entry.data is not None else b""
        kind = entry.artifact_type or ""
        if denylist_only and denylist_regex:
            text = raw.decode("utf-8", errors="ignore")
            for pattern in denylist_regex:
                if pattern.search(text):
                    denylist_hits.append(f"{entry.path}:{pattern.pattern}")
                    break
        parsed = must_parse_artifact(kind, raw, dialects=dialects)
        parse_results.append(parsed)
        if not parsed.ok:
            parse_failures.append(entry.path)
            continue
        if parsed.ambiguous:
            ambiguous.append(f"{entry.path}:{len(parsed.distinct_documents)}")
        for document in parsed.distinct_documents:
            try:
                layer = project_artifact(kind, document, source_role=entry.source_role)
            except ConfigProjectionError as exc:
                schema_rejects.append(f"{entry.path}:projection:{exc}")
                continue
            layers.append((entry, layer))
            unguarded = effective_authority(baseline, layer, trust="unguarded")
            must_authority = join(must_authority, unguarded.authority)
            for decision in unguarded.decisions:
                if decision.kind == "schema":
                    schema_rejects.append(f"{entry.path}:{decision.key}:{decision.detail}")

    ordered_layers = [layer for _entry, layer in sorted(layers, key=_layer_sort_key)]
    gated = (
        fold_layers(baseline, ordered_layers, trust="repo", execution_trust=execution_trust)
        if ordered_layers
        else EffectiveResult(baseline)
    )

    widening: list[str] = []
    for decision in gated.decisions:
        if decision.kind == "schema":
            continue
        if decision.widening or decision.action in ("reject", "clip", "strip", "ignore"):
            widening.append(f"{decision.key}:{decision.action}")
    widening = sorted(set(widening))
    schema_rejects = sorted(set(schema_rejects))

    reasons: list[str] = []
    if structural:
        reasons.append("R8/R9 structural: " + "; ".join(structural[:8]))
    if parse_failures:
        reasons.append("R7 unparseable artefact(s): " + ", ".join(parse_failures[:8]))
    if schema_rejects:
        reasons.append("R6 schema reject(s): " + ", ".join(schema_rejects[:8]))
    if ambiguous:
        reasons.append("must-parse ambiguity: " + ", ".join(ambiguous[:8]))
    if widening:
        reasons.append("widening request(s): " + ", ".join(widening[:12]))
    if denylist_hits:
        reasons.append("denylist hit: " + ", ".join(denylist_hits[:8]))

    if structural or parse_failures or schema_rejects:
        verdict = Verdict.REJECT
    elif denylist_only:
        verdict = Verdict.REJECT if denylist_hits else Verdict.ADMIT
    elif le(must_authority, baseline):
        verdict = Verdict.ADMIT
    elif allow_rewrite and le(gated.authority, baseline):
        verdict = Verdict.REWRITE
    else:
        verdict = Verdict.REJECT

    summary = tuple((e.path, e.artifact_type or "") for e in enumeration.artifacts())
    return BundleAdmission(
        verdict=verdict,
        baseline_name=baseline_name,
        must_authority=must_authority,
        gated=gated,
        enumeration=enumeration,
        reasons=tuple(reasons),
        structural_issues=structural,
        parse_failures=tuple(parse_failures),
        schema_rejects=tuple(schema_rejects),
        widening=tuple(widening),
        ambiguous=tuple(ambiguous),
        artifact_summary=summary,
        parse_results=tuple(parse_results),
    )


def admit_repository(
    root: str,
    *,
    baseline: Authority | None = None,
    baseline_name: str = "moderate",
    allow_rewrite: bool = True,
    enumeration: BundleEnumeration | None = None,
) -> BundleAdmission:
    """Convenience wrapper: admit a repository directory against a named baseline."""
    resolved = baseline if baseline is not None else default_baseline(baseline_name)
    return admit_bundle_full(
        resolved,
        enumeration=enumeration if enumeration is not None else enumerate_bundle(root),
        allow_rewrite=allow_rewrite,
        baseline_name=baseline_name,
    )


def admission_record(
    admission: BundleAdmission,
    *,
    baseline: Authority,
    admitted_at: str,
    expires_at: str = "",
    baseline_name: str = "",
) -> AdmissionRecord:
    """Build the content-bound :class:`AdmissionRecord` for a bundle admission."""
    artifacts: list[ArtifactRecord] = []
    for entry in admission.enumeration.entries:
        if entry.kind == "symlink":
            continue
        canonical = ""
        if entry.artifact_type is not None and entry.data is not None:
            parsed = must_parse_artifact(entry.artifact_type, entry.data)
            if parsed.ok and parsed.distinct_documents:
                canonical = hashlib.sha256(canonical_doc(parsed.distinct_documents[0]).encode("utf-8")).hexdigest()
        artifacts.append(
            ArtifactRecord(
                path=entry.path,
                sha256=entry.sha256 or "",
                role="artifact" if entry.artifact_type is not None else "file",
                canonical_sha256=canonical,
            )
        )
    return AdmissionRecord(
        bundle_digest=admission.enumeration.digest,
        baseline_digest=baseline.digest(),
        cap=admission.cap,
        policy_digest=policy_digest(baseline_name or admission.baseline_name or "moderate"),
        admitted_at=admitted_at,
        gate_version=GATE_VERSION,
        expires_at=expires_at,
        harness_version=HARNESS_VERSION,
        parser_version=PARSER_VERSION,
        baseline_name=baseline_name or admission.baseline_name,
        verdict=admission.verdict.value,
        artifacts=tuple(artifacts),
    )


# ---------------------------------------------------------------------------
# Phase 0 API (kept unchanged for the Phase 0 tests)
# ---------------------------------------------------------------------------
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
    """Admit a bundle of artefacts (Phase 0: conjunction of per-artefact must checks)."""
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


def _unused(_: Any) -> None:  # pragma: no cover
    return None


def _unused2(_: Mapping[str, Any]) -> None:  # pragma: no cover
    return None


_ = field
