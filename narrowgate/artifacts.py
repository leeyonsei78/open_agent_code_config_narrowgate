"""Closed-world artefact enumeration (R9) — Phase 1 stub.

Planned surface (blueprint §6.2): enumerate every repository-controlled
configuration artefact under a bundle root, including hidden files, submodule
gitlink entries, symlinks, nested repositories and archives —
``enumerate_artifacts(root) -> list[ArtifactRecord]`` with ``ArtifactRecord``
from :mod:`narrowgate.attest.manifest`.

Phase 0 does not implement enumeration; the function raises
``NotImplementedError`` so that no caller can mistake the stub for a working
closed-world enumerator.
"""

from __future__ import annotations

import os
from typing import Any

PHASE = "Phase 1"


def enumerate_artifacts(root: str | os.PathLike[str]) -> Any:
    """Enumerate all configuration artefacts below ``root`` (Phase 1)."""
    raise NotImplementedError("artifacts.enumerate_artifacts is a Phase 1 stub")
