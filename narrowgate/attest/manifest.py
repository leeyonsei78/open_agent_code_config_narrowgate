"""Content-bound admission record (Definition 4.3, Theorem 4) — Phase 0 minimal.

The record binds the approval to

* the canonical digest of the normalised artefact set (``bundle_digest``),
* the derived authority cap (``cap``),
* the operator baseline digest and policy digest,
* the gate version and the admission date.

Signing uses HMAC-SHA-256 with a caller-supplied key (Ed25519 is an optional
Phase 1 dependency).  The record is an instance of the manifest fields listed
in docs/FORMAL_MODEL.md § 7 (``bundle_digest``, ``effective_authority_cap``,
``policy_digest``, ``gate_version``, ``admitted_at``, ``signature``).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from ..lattice import Authority, canonical_json

GATE_VERSION = "0.1.0"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class ArtifactRecord:
    path: str
    sha256: str
    role: str = "repo"


def bundle_digest(files: Mapping[str, bytes] | Sequence[ArtifactRecord]) -> str:
    """SHA-256 of the canonical ``(path, sha256)`` list, sorted by path.

    The digest is independent of the mapping iteration order.
    """
    if isinstance(files, Mapping):
        records = [ArtifactRecord(path=str(path), sha256=sha256_bytes(data)) for path, data in files.items()]
    else:
        records = list(files)
    payload = sorted((r.path, r.sha256) for r in records)
    return hashlib.sha256(canonical_json([list(item) for item in payload]).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AdmissionRecord:
    bundle_digest: str
    baseline_digest: str
    cap: Authority
    policy_digest: str
    admitted_at: str = ""
    gate_version: str = GATE_VERSION

    def payload(self) -> str:
        data: dict[str, Any] = {
            "admitted_at": self.admitted_at,
            "baseline_digest": self.baseline_digest,
            "bundle_digest": self.bundle_digest,
            "cap": self.cap.to_dict(),
            "gate_version": self.gate_version,
            "policy_digest": self.policy_digest,
        }
        return canonical_json(data)

    def digest(self) -> str:
        return hashlib.sha256(self.payload().encode("utf-8")).hexdigest()


def sign_record(record: AdmissionRecord, key: bytes) -> str:
    """HMAC-SHA-256 signature (hex) over the canonical record payload."""
    return hmac.new(key, record.payload().encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(record: AdmissionRecord, signature_hex: str, key: bytes) -> bool:
    expected = sign_record(record, key)
    return hmac.compare_digest(expected, signature_hex)
