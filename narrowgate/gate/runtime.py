"""Runtime re-verification primitives (Theorem 4) — Phase 0 minimal.

Approval at time ``t0`` does not bind anything unless the bytes actually read
at the later time ``t1`` are hashed again.  :func:`read_verified` opens the
path with ``O_NOFOLLOW``, checks that it is a regular file and hashes the
bytes read from the *same file descriptor* (no path re-resolution, so a
check-to-use race on the path cannot slip different content in).

Path traversal, case-collision checks, submodule commit IDs and hard links are
Phase 1 (R8).
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from pathlib import Path

__all__ = [
    "RuntimeGateError",
    "DigestMismatch",
    "SymlinkRejected",
    "NotRegularFile",
    "read_verified",
]


class RuntimeGateError(Exception):
    """Base class for runtime gate refusals (all are fail-closed)."""


class DigestMismatch(RuntimeGateError):
    """The bytes read do not hash to the approved digest."""


class SymlinkRejected(RuntimeGateError):
    """The path is a symbolic link (O_NOFOLLOW)."""


class NotRegularFile(RuntimeGateError):
    """The path is not a regular file (directory, FIFO, device, ...)."""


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
