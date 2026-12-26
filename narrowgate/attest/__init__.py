"""Content-bound attestation: manifest digests and the admission record (Phase 0 minimal)."""

from __future__ import annotations

from .manifest import (
    GATE_VERSION,
    AdmissionRecord,
    ArtifactRecord,
    bundle_digest,
    sha256_bytes,
    sign_record,
    verify_signature,
)

__all__ = [
    "GATE_VERSION",
    "AdmissionRecord",
    "ArtifactRecord",
    "bundle_digest",
    "sha256_bytes",
    "sign_record",
    "verify_signature",
]
