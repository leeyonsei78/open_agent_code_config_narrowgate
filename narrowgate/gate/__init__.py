"""Gate: admission (import boundary), runtime re-verification, rule registry.

Phase 0 provides a *provisional* admission gate built on the minimal merge and
must-parse core, and the content-bound re-verification primitives.  Phase 1
completes the rule set R1–R9 and the runtime wrapper.
"""

from __future__ import annotations

from .admission import AdmissionResult, Verdict, admit_bundle, admit_document
from .rules import RULES, Rule

__all__ = [
    "AdmissionResult",
    "Verdict",
    "admit_bundle",
    "admit_document",
    "RULES",
    "Rule",
]
