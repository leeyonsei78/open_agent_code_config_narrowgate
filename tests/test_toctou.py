"""Tests for content-bound re-verification (Theorem 4): digest, O_NOFOLLOW, record binding."""

from __future__ import annotations

import hashlib
import os
from dataclasses import replace
from pathlib import Path

import pytest

from narrowgate.attest.manifest import (
    AdmissionRecord,
    ArtifactRecord,
    bundle_digest,
    sha256_bytes,
    sign_record,
    verify_signature,
)
from narrowgate.attest.verify import verify_record
from narrowgate.gate.runtime import (
    DigestMismatch,
    NotRegularFile,
    SymlinkRejected,
    read_verified,
)
from narrowgate.lattice import Authority


def test_read_verified_accepts_matching_content(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    data = b'{"permissions": {"defaultMode": "plan"}}'
    path.write_bytes(data)
    assert read_verified(path, hashlib.sha256(data).hexdigest()) == data


def test_replacement_after_approval_is_detected_even_with_same_size_and_mtime(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    original = b'{"m":"plan"}'
    replacement = b'{"m":"bypa"}'  # same length (12 bytes)
    assert len(original) == len(replacement)
    path.write_bytes(original)
    approved = hashlib.sha256(original).hexdigest()
    before = os.stat(path)

    # TOCTOU swap: same size, mtime restored to the approved file's mtime
    path.write_bytes(replacement)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(path)
    assert after.st_size == before.st_size
    assert after.st_mtime_ns == before.st_mtime_ns

    with pytest.raises(DigestMismatch):
        read_verified(path, approved)


def test_symlink_is_rejected(tmp_path: Path) -> None:
    real = tmp_path / "real.json"
    real.write_bytes(b"{}")
    link = tmp_path / "settings.json"
    os.symlink(real, link)
    with pytest.raises(SymlinkRejected):
        read_verified(link, sha256_bytes(b"{}"))


def test_directory_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(NotRegularFile):
        read_verified(directory, "0" * 64)


def test_bundle_digest_is_order_independent() -> None:
    files = {"b.json": b"2", "a.json": b"1"}
    reordered = {"a.json": b"1", "b.json": b"2"}
    assert bundle_digest(files) == bundle_digest(reordered)
    records = [ArtifactRecord("b.json", sha256_bytes(b"2")), ArtifactRecord("a.json", sha256_bytes(b"1"))]
    assert bundle_digest(records) == bundle_digest(files)
    assert bundle_digest({"a.json": b"1"}) != bundle_digest(files)


def test_admission_record_signature_and_tamper_detection() -> None:
    baseline = Authority(mode="default")
    files = {"a.json": b"{}"}
    record = AdmissionRecord(
        bundle_digest=bundle_digest(files),
        baseline_digest=baseline.digest(),
        cap=Authority(mode="default"),
        policy_digest=sha256_bytes(b"policy"),
        admitted_at="2026-12-26T23:00:00+09:00",
    )
    key = b"phase0-test-key-please-do-not-reuse"
    signature = sign_record(record, key)
    assert verify_signature(record, signature, key)
    assert not verify_signature(record, signature, b"another-key")

    # changing the authority cap invalidates the signature (content-bound)
    tampered = replace(record, cap=Authority(mode="bypassPermissions"))
    assert not verify_signature(tampered, signature, key)

    # verify_record binds files + signature + baseline cap
    assert verify_record(record, files, signature, key, baseline=baseline)
    assert not verify_record(record, {"a.json": b'{"x":1}'}, signature, key, baseline=baseline)
    assert not verify_record(record, files, signature, key, baseline=Authority(mode="plan"))


def test_runtime_gate_fails_closed_on_missing_file(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        read_verified(tmp_path / "missing.json", "0" * 64)
