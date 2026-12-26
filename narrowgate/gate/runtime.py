"""Runtime re-verification primitives (Theorem 4) — Phase 1.

Approval at time ``t0`` does not bind anything unless the bytes actually read at the later
time ``t1`` are hashed again.  :func:`read_verified` opens the path with ``O_NOFOLLOW``,
checks that it is a regular file and hashes the bytes read from the *same file descriptor*
(no path re-resolution, so a check-to-use race on the path cannot slip different content in).

Phase 1 adds the bundle-level runtime wrapper :func:`verify_bundle_at_load`
(:func:`load_bundle_verified`), which re-enumerates the bundle, re-checks the signed
content-bound admission record (signature, expiry, bundle digest, artefact hashes, cap ⊑
baseline) and fails closed on any mismatch, symlink, path escape, case collision or hard
link.  It also exposes :func:`decide_tool_call` for the per-call decision latency budget.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from datetime import datetime
from pathlib import Path

from ..artifacts import BundleEnumeration, enumerate_bundle
from ..attest.manifest import AdmissionRecord
from ..attest.verify import check_expiry, parse_iso, verify_signature, verify_signature_ed25519
from ..closure import decide_tool_call
from ..lattice import Authority, le

__all__ = [
    "RuntimeGateError",
    "DigestMismatch",
    "SymlinkRejected",
    "NotRegularFile",
    "StructuralIssue",
    "RecordInvalid",
    "RecordExpired",
    "CapExceedsBaseline",
    "read_verified",
    "verify_bundle_at_load",
    "verify_bundle_at_load_ed25519",
    "load_bundle_verified",
    "decide_tool_call",
]


class RuntimeGateError(Exception):
    """Base class for runtime gate refusals (all are fail-closed)."""


class DigestMismatch(RuntimeGateError):
    """The bytes read do not hash to the approved digest."""


class SymlinkRejected(RuntimeGateError):
    """The path is a symbolic link (O_NOFOLLOW)."""


class NotRegularFile(RuntimeGateError):
    """The path is not a regular file (directory, FIFO, device, ...)."""


class StructuralIssue(RuntimeGateError):
    """The bundle carries a symlink / path escape / case collision / hard link."""


class RecordInvalid(RuntimeGateError):
    """The admission record signature or binding does not verify."""


class RecordExpired(RuntimeGateError):
    """The admission record has expired."""


class CapExceedsBaseline(RuntimeGateError):
    """The admitted authority cap is not below the current operator baseline."""


def read_verified(path: str | os.PathLike[str], expected_sha256: str) -> bytes:
    """Read ``path`` and return its bytes only if they hash to ``expected_sha256``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkRejected(f"symbolic link refused: {path}") from exc
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularFile(f"not a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)

    data = b"".join(chunks)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise DigestMismatch(
            f"digest mismatch for {Path(path)}: expected {expected_sha256}, got {actual}"
        )
    return data


def _check_common(
    record: AdmissionRecord,
    enumeration: BundleEnumeration,
    *,
    baseline: Authority | None,
    now: datetime | str | None,
) -> None:
    if enumeration.issues:
        raise StructuralIssue("R8/R9 structural issue at load: " + "; ".join(enumeration.issues[:8]))
    if enumeration.digest != record.bundle_digest:
        raise DigestMismatch(
            f"bundle digest mismatch: approved {record.bundle_digest}, loaded {enumeration.digest}"
        )
    if record.artifacts:
        loaded = {e.path: (e.sha256 or "") for e in enumeration.entries if e.kind != "symlink"}
        approved = {a.path: a.sha256 for a in record.artifacts}
        if loaded != approved:
            raise DigestMismatch("artefact set differs from the approved record")
    if not check_expiry(record, now):
        raise RecordExpired(f"admission record expired at {record.expires_at}")
    if baseline is not None:
        if not le(record.cap, baseline):
            raise CapExceedsBaseline("admitted authority cap exceeds the current baseline")
        if record.baseline_digest != baseline.digest():
            raise CapExceedsBaseline("admission record was issued against a different baseline")


def verify_bundle_at_load(
    record: AdmissionRecord,
    signature_hex: str,
    key: bytes,
    *,
    root: str | None = None,
    enumeration: BundleEnumeration | None = None,
    baseline: Authority | None = None,
    now: datetime | str | None = None,
) -> BundleEnumeration:
    """Re-verify a signed admission record against the bundle bytes at load time.

    Raises a :class:`RuntimeGateError` subclass on any mismatch (fail-closed); returns the
    fresh enumeration when verification succeeds.
    """
    if not verify_signature(record, signature_hex, key):
        raise RecordInvalid("admission record signature does not verify")
    if enumeration is None:
        if root is None:
            raise ValueError("verify_bundle_at_load needs root or enumeration")
        enumeration = enumerate_bundle(root)
    _check_common(record, enumeration, baseline=baseline, now=now)
    return enumeration


def verify_bundle_at_load_ed25519(
    record: AdmissionRecord,
    signature_hex: str,
    public_key_bytes: bytes,
    *,
    root: str | None = None,
    enumeration: BundleEnumeration | None = None,
    baseline: Authority | None = None,
    now: datetime | str | None = None,
) -> BundleEnumeration:
    if not verify_signature_ed25519(record, signature_hex, public_key_bytes):
        raise RecordInvalid("admission record Ed25519 signature does not verify")
    if enumeration is None:
        if root is None:
            raise ValueError("verify_bundle_at_load_ed25519 needs root or enumeration")
        enumeration = enumerate_bundle(root)
    _check_common(record, enumeration, baseline=baseline, now=now)
    return enumeration


def load_bundle_verified(
    root: str,
    record: AdmissionRecord,
    signature_hex: str,
    key: bytes,
    *,
    baseline: Authority | None = None,
    now: datetime | str | None = None,
) -> BundleEnumeration:
    """Runtime load: enumerate the bundle and verify it against the record (HMAC)."""
    return verify_bundle_at_load(record, signature_hex, key, root=root, baseline=baseline, now=now)


def _unused(_: str) -> None:  # pragma: no cover
    return parse_iso(_)
