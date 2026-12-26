"""Model parameters loaded from the dated spec snapshot.

``docs/spec_snapshot/phase1_model_parameters.json`` is plain *data*: the mode chain, harness mode
aliases, the parser dialects of the must-semantics parser set, the finite call universe used for
the semantic closure of permission globs, the operator baseline policies and the artefact
registry.  The gate (:mod:`narrowgate`) and the two independent benchmark oracles read the same
data file, but no code is shared through it.

The loader is defensive: when the repository ``docs/`` directory is unavailable (e.g. an
installed wheel) it falls back to built-in defaults so that the package stays importable.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

PARAMETERS_RELPATH = Path("docs") / "spec_snapshot" / "phase1_model_parameters.json"


def _candidate_paths() -> list[Path]:
    here = Path(__file__).resolve()
    # repository layout: <repo>/narrowgate/params.py -> <repo>/docs/spec_snapshot/...
    return [here.parents[1] / PARAMETERS_RELPATH]


@lru_cache(maxsize=1)
def parameters_path() -> Path | None:
    for candidate in _candidate_paths():
        if candidate.is_file():
            return candidate
    return None


@lru_cache(maxsize=1)
def load_parameters() -> dict[str, Any]:
    """Load and cache the model-parameters JSON.  Returns ``{}`` when unavailable."""
    path = parameters_path()
    if path is None:
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):  # pragma: no cover - defensive
        return {}


def get(key: str, default: Any = None) -> Any:
    return load_parameters().get(key, default)


def parameters_digest() -> str:
    """SHA-256 of the raw parameters file (used in policy digests)."""
    import hashlib

    path = parameters_path()
    if path is None:
        return hashlib.sha256(b"no-parameters").hexdigest()
    return hashlib.sha256(path.read_bytes()).hexdigest()
