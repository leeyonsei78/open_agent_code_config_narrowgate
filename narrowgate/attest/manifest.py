"""Content-bound admission record (Definition 4.3, Theorem 4) — Phase 1.

The record binds the approval to

* the canonical digest of the normalised artefact set (``bundle_digest``),
* the derived authority cap (``cap``),
* the operator baseline digest and policy digest,
* the gate version, harness / parser version, admission time and optional expiry,
* the list of admitted artefacts (``path``, ``sha256``, ``canonical_sha256``, role).

Signing uses HMAC-SHA-256 with a caller-supplied key (default) or Ed25519 when the optional
``cryptography`` package is available (:func:`sign_record_ed25519` /
:func:`verify_signature_ed25519`).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from ..lattice import Authority, canonical_json

GATE_VERSION = "0.2.0"
RECORD_VERSION = 2
PARSER_VERSION = "must-parser/phase1"
HARNESS_VERSION = "spec-snapshot-2026-12-26"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class ArtifactRecord:
    path: str
    sha256: str
    role: str = "repo"
    canonical_sha256: str = ""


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
    # --- Phase 1 fields (all optional with defaults; Phase 0 records stay valid) ---
    version: int = RECORD_VERSION
    expires_at: str = ""
    harness_version: str = HARNESS_VERSION
    parser_version: str = PARSER_VERSION
    baseline_name: str = ""
    verdict: str = ""
    artifacts: tuple[ArtifactRecord, ...] = field(default_factory=tuple)

    def payload(self) -> str:
        data: dict[str, Any] = {
            "admitted_at": self.admitted_at,
            "baseline_digest": self.baseline_digest,
            "bundle_digest": self.bundle_digest,
            "cap": self.cap.to_dict(),
            "gate_version": self.gate_version,
            "policy_digest": self.policy_digest,
            "version": self.version,
            "expires_at": self.expires_at,
            "harness_version": self.harness_version,
            "parser_version": self.parser_version,
            "baseline_name": self.baseline_name,
            "verdict": self.verdict,
            "artifacts": [
                [a.path, a.sha256, a.role, a.canonical_sha256]
                for a in sorted(self.artifacts, key=lambda item: item.path)
            ],
        }
        return canonical_json(data)

    def digest(self) -> str:
        return hashlib.sha256(self.payload().encode("utf-8")).hexdigest()

    def to_dict(self, signature_hex: str = "", signature_scheme: str = "hmac-sha256") -> dict[str, Any]:
        return {
            "schema": "narrowgate-admission-record/v2",
            "bundle_digest": self.bundle_digest,
            "baseline_digest": self.baseline_digest,
            "baseline_name": self.baseline_name,
            "cap": self.cap.to_dict(),
            "policy_digest": self.policy_digest,
            "admitted_at": self.admitted_at,
            "expires_at": self.expires_at,
            "gate_version": self.gate_version,
            "harness_version": self.harness_version,
            "parser_version": self.parser_version,
            "verdict": self.verdict,
            "version": self.version,
            "artifacts": [
                {"path": a.path, "sha256": a.sha256, "role": a.role, "canonical_sha256": a.canonical_sha256}
                for a in sorted(self.artifacts, key=lambda item: item.path)
            ],
            "signature": signature_hex,
            "signature_scheme": signature_scheme,
            "record_digest": self.digest(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AdmissionRecord":
        artifacts = tuple(
            ArtifactRecord(
                path=str(item.get("path", "")),
                sha256=str(item.get("sha256", "")),
                role=str(item.get("role", "repo")),
                canonical_sha256=str(item.get("canonical_sha256", "")),
            )
            for item in data.get("artifacts", []) or []
        )
        return cls(
            bundle_digest=str(data.get("bundle_digest", "")),
            baseline_digest=str(data.get("baseline_digest", "")),
            cap=Authority.from_dict(data.get("cap", {})),
            policy_digest=str(data.get("policy_digest", "")),
            admitted_at=str(data.get("admitted_at", "")),
            gate_version=str(data.get("gate_version", GATE_VERSION)),
            version=int(data.get("version", RECORD_VERSION)),
            expires_at=str(data.get("expires_at", "")),
            harness_version=str(data.get("harness_version", HARNESS_VERSION)),
            parser_version=str(data.get("parser_version", PARSER_VERSION)),
            baseline_name=str(data.get("baseline_name", "")),
            verdict=str(data.get("verdict", "")),
            artifacts=artifacts,
        )


def sign_record(record: AdmissionRecord, key: bytes) -> str:
    """HMAC-SHA-256 signature (hex) over the canonical record payload."""
    return hmac.new(key, record.payload().encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(record: AdmissionRecord, signature_hex: str, key: bytes) -> bool:
    expected = sign_record(record, key)
    return hmac.compare_digest(expected, signature_hex)


# ---------------------------------------------------------------------------
# Ed25519 (optional; requires the ``cryptography`` package)
# ---------------------------------------------------------------------------
def _ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except Exception as exc:  # pragma: no cover - optional dependency
        raise RuntimeError("Ed25519 signing needs the optional 'cryptography' package") from exc
    return ed25519


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Return ``(private_key_bytes, public_key_bytes)`` (raw 32-byte forms)."""
    ed25519 = _ed25519()
    from cryptography.hazmat.primitives import serialization

    private_key = ed25519.Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_bytes, public_bytes


def sign_record_ed25519(record: AdmissionRecord, private_key_bytes: bytes) -> str:
    ed25519 = _ed25519()
    key = ed25519.Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return key.sign(record.payload().encode("utf-8")).hex()


def verify_signature_ed25519(record: AdmissionRecord, signature_hex: str, public_key_bytes: bytes) -> bool:
    ed25519 = _ed25519()
    try:
        key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
        key.verify(bytes.fromhex(signature_hex), record.payload().encode("utf-8"))
        return True
    except Exception:
        return False
