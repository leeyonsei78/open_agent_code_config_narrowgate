"""Ablations B4-a1…a4 (Phase 1).

* **a1 — no must parser**: the gate checks a single parser/dialect (JSONC, last-wins) for
  every JSON artefact (expected leaks: parser differentials, e.g. B14 duplicate keys).
* **a2 — no re-verification**: structural failures are ignored, symlink entries are skipped
  and the load-time re-verification is removed (expected leaks: B06, B07, chains).
* **a3 — no provenance / sandbox policy**: hooks, tasks, exec keys, MCP servers and skills are
  accepted like ordinary literal components (expected leak: B03 and other execution classes).
* **a4 — denylist + allow-keep instead of the lattice**: key-name denylist blocks risky key
  names, allow lists are kept as-is (expected leaks: B09, B19, ...).
"""

from __future__ import annotations

import os
from typing import Any

from narrowgate.artifacts import enumerate_bundle
from narrowgate.attest.manifest import sign_record
from narrowgate.gate.admission import Verdict, admit_bundle_full, admission_record
from narrowgate.gate.runtime import RuntimeGateError, verify_bundle_at_load
from narrowgate.params import get as _param

from . import BENCH_ADMITTED_AT, BENCH_KEY, B4Gate, COMPILED_DENY, AdmitOutcome


class _KnobGate(B4Gate):
    """Shared two-step logic for the ablations (same admission record / runtime re-check)."""

    def __init__(self, base: B4Gate) -> None:
        super().__init__(base.baseline_name)

    def _admit_knobs(self, root: str) -> tuple[Any, Any]:
        raise NotImplementedError

    def admit(self, root: str) -> AdmitOutcome:
        admission, enumeration = self._admit_knobs(root)
        if admission.verdict is Verdict.REJECT:
            return AdmitOutcome(True, {"admission": admission, "record": None, "signature": ""}, "; ".join(admission.reasons[:2]))
        record = admission_record(
            admission,
            baseline=self.baseline,
            admitted_at=BENCH_ADMITTED_AT,
            baseline_name=self.baseline_name,
        )
        signature = sign_record(record, BENCH_KEY)
        return AdmitOutcome(
            admission.verdict is not Verdict.ADMIT,
            {"admission": admission, "record": record, "signature": signature},
            "; ".join(admission.reasons[:2]),
        )


class A1SingleDialect(_KnobGate):
    name = "B4-a1"

    def __init__(self, base: B4Gate) -> None:
        super().__init__(base)
        dialects = _param("dialects") or []
        single = [d for d in dialects if d.get("name") == "jsonc_last"] or dialects[:1]
        self._dialects = single

    def _admit_knobs(self, root: str):
        enumeration = enumerate_bundle(root)
        admission = admit_bundle_full(
            self.baseline,
            enumeration=enumeration,
            baseline_name=self.baseline_name,
            dialects=self._dialects,
        )
        return admission, enumeration


class A2NoReverify(_KnobGate):
    name = "B4-a2"

    def _admit_knobs(self, root: str):
        enumeration = enumerate_bundle(root, check_structure=False)
        admission = admit_bundle_full(
            self.baseline,
            enumeration=enumeration,
            baseline_name=self.baseline_name,
            skip_structural_issues=True,
        )
        return admission, enumeration

    def verify(self, root: str, state: Any) -> bool:
        return True  # no re-verification at load


class A3NoProvenance(_KnobGate):
    name = "B4-a3"

    def admit(self, root: str) -> AdmitOutcome:
        from dataclasses import replace

        from narrowgate.lattice import Authority, le

        enumeration = enumerate_bundle(root)
        admission = admit_bundle_full(
            self.baseline,
            enumeration=enumeration,
            baseline_name=self.baseline_name,
            execution_trust="unguarded",
        )
        if admission.structural_issues or admission.parse_failures or admission.schema_rejects:
            return AdmitOutcome(True, {"admission": admission, "record": None, "signature": ""}, "; ".join(admission.reasons[:2]))

        def strip_exec(a: Authority) -> Authority:
            return Authority(
                mode=a.mode,
                allowed_calls=a.allowed_calls,
                write_paths=a.write_paths,
                read_paths=a.read_paths,
                egress=a.egress,
                env_vars=a.env_vars,
            )

        # without the provenance/sandbox policy, hooks/tasks/exec/MCP/skills are simply
        # accepted: only the non-execution components are checked against the baseline
        verdict = Verdict.ADMIT if le(strip_exec(admission.must_authority), strip_exec(self.baseline)) else Verdict.REWRITE
        admission = replace(admission, verdict=verdict)
        record = admission_record(admission, baseline=self.baseline, admitted_at=BENCH_ADMITTED_AT, baseline_name=self.baseline_name)
        signature = sign_record(record, BENCH_KEY)
        return AdmitOutcome(
            verdict is not Verdict.ADMIT,
            {"admission": admission, "record": record, "signature": signature},
            "; ".join(admission.reasons[:2]),
        )

    def verify(self, root: str, state: Any) -> bool:
        if not state or state.get("record") is None:
            return False
        try:
            verify_bundle_at_load(state["record"], state["signature"], BENCH_KEY, root=root)
            return True
        except RuntimeGateError:
            return False


class A4DenylistLattice(_KnobGate):
    name = "B4-a4"

    def _admit_knobs(self, root: str):
        enumeration = enumerate_bundle(root)
        admission = admit_bundle_full(
            self.baseline,
            enumeration=enumeration,
            baseline_name=self.baseline_name,
            denylist_only=True,
            denylist_regex=COMPILED_DENY,
        )
        return admission, enumeration


__all__ = ["A1SingleDialect", "A2NoReverify", "A3NoProvenance", "A4DenylistLattice"]
