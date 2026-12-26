"""Re-verification helpers (Phase 0: signature + digest binding)."""

from __future__ import annotations

from typing import Mapping

from ..lattice import Authority, le
from .manifest import AdmissionRecord, bundle_digest, verify_signature

__all__ = ["verify_record"]


def verify_record(
    record: AdmissionRecord,
    files: Mapping[str, bytes],
    signature_hex: str,
    key: bytes,
    *,
    baseline: Authority | None = None,
) -> bool:
    """Re-check that ``files`` are exactly the admitted, signed and bounded set."""
    if not verify_signature(record, signature_hex, key):
        return False
    if bundle_digest(files) != record.bundle_digest:
        return False
    if baseline is not None and not le(record.cap, baseline):
        return False
    return True
