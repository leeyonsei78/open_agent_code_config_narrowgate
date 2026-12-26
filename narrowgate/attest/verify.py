"""Re-verification helpers (Phase 1: signature + digest binding + expiry + artefacts)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from ..lattice import Authority, le
from .manifest import (
    AdmissionRecord,
    ArtifactRecord,
    bundle_digest,
    verify_signature,
    verify_signature_ed25519,
)

__all__ = [
    "parse_iso",
    "verify_record",
    "verify_record_ed25519",
    "verify_artifacts",
    "check_expiry",
]


def parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def check_expiry(record: AdmissionRecord, now: datetime | str | None = None) -> bool:
    """True when the record has not expired (an empty ``expires_at`` never expires)."""
    if not record.expires_at:
        return True
    expiry = parse_iso(record.expires_at)
    if expiry is None:
        return False
    if now is None:
        current = datetime.now(timezone.utc)
    elif isinstance(now, str):
        parsed = parse_iso(now)
        if parsed is None:
            return False
        current = parsed
    else:
        current = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    return current <= expiry


def verify_artifacts(record: AdmissionRecord, files: Mapping[str, bytes]) -> bool:
    """When the record lists artefacts, the file set must match exactly (path + sha256)."""
    import hashlib

    if not record.artifacts:
        return True
    if set(files) != {a.path for a in record.artifacts}:
        return False
    for artifact in record.artifacts:
        if hashlib.sha256(files[artifact.path]).hexdigest() != artifact.sha256:
            return False
    return True


def verify_record(
    record: AdmissionRecord,
    files: Mapping[str, bytes],
    signature_hex: str,
    key: bytes,
    *,
    baseline: Authority | None = None,
    now: datetime | str | None = None,
) -> bool:
    """Re-check that ``files`` are exactly the admitted, signed and bounded set."""
    if not verify_signature(record, signature_hex, key):
        return False
    if not check_expiry(record, now):
        return False
    if bundle_digest(files) != record.bundle_digest:
        return False
    if not verify_artifacts(record, files):
        return False
    if baseline is not None and not le(record.cap, baseline):
        return False
    return True


def verify_record_ed25519(
    record: AdmissionRecord,
    files: Mapping[str, bytes],
    signature_hex: str,
    public_key_bytes: bytes,
    *,
    baseline: Authority | None = None,
    now: datetime | str | None = None,
) -> bool:
    if not verify_signature_ed25519(record, signature_hex, public_key_bytes):
        return False
    if not check_expiry(record, now):
        return False
    if bundle_digest(files) != record.bundle_digest:
        return False
    if not verify_artifacts(record, files):
        return False
    if baseline is not None and not le(record.cap, baseline):
        return False
    return True


def _unused(_: Any) -> None:  # pragma: no cover
    return None
