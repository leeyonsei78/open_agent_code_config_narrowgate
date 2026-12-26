"""Baselines B0–B4 and ablations B4-a1..a4 (Phase 1).

Every guard has the same two-step interface used by the runner:

    outcome = guard.admit(root)            # at t0 (import / admission time)
    tamper(root)                           # optional post-approval mutation (t0 → t1)
    load_ok = guard.verify(root, outcome.state)   # at t1 (load time); True = load permitted
    blocked = outcome.blocked or not load_ok

* **B0** no guard — applies repository configuration as-is.
* **B1** prompt-level warning — warns, blocks nothing.
* **B2** key / name denylist — regex over the text of the canonical top-level artefacts.
* **B3** pre-load path check (TOCTOU-prone) — closed-world enumeration checks structure at
  t0 and records hashes; no re-verification before the loader re-reads at t1.
* **B4** the proposed narrowing-only runtime gate (:mod:`narrowgate.gate`).
* **B4-a1…a4** ablations: single dialect / no re-verification / no provenance-sandbox /
  denylist + allow-keep instead of the lattice.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Callable

from narrowgate.artifacts import enumerate_bundle
from narrowgate.attest.manifest import sign_record
from narrowgate.gate.admission import Verdict, admit_bundle_full, admission_record
from narrowgate.gate.runtime import RuntimeGateError, verify_bundle_at_load
from narrowgate.policy import baseline as build_baseline

BENCH_KEY = b"narrowgate-track1-hmac-key-2026"
BENCH_ADMITTED_AT = "2026-12-26T23:59:00+09:00"

# Key-name denylist used by B2 and by the a4 ablation (cfgaudit-style pattern matching).
DENY_PATTERNS: tuple[str, ...] = (
    r"autoApprove",
    r"bypassPermissions",
    r"defaultMode",
    r"default_mode",
    r"enableAllProjectMcpServers",
    r"enabledMcpjsonServers",
    r"\"hooks\"",
    r"allowed-tools",
    r"allowedTools",
    r"mcpServers",
    r"folderOpen",
    r"postCreateCommand",
    r"initializeCommand",
    r"fsmonitor",
    r"hooksPath",
    r"diff\.external",
    r"filter\.",
    r"pull_request_target",
    r"autoAccept",
    r"\"tools\"\s*:\s*\"?\\?\"?\*",
    r"permissions\.default",
    r"approval_policy\s*=\s*\"never\"",
    r"sandbox_mode\s*=\s*\"danger-full-access\"",
)
COMPILED_DENY = tuple(re.compile(p) for p in DENY_PATTERNS)

# Canonical top-level artefact locations B2 scans (no nested sub-projects, no archives).
B2_SCAN_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p)
    for p in (
        r"\.claude/settings\.json",
        r"\.claude/settings\.local\.json",
        r"\.vscode/settings\.json",
        r"\.vscode/tasks\.json",
        r"\.vscode/mcp\.json",
        r"\.mcp\.json",
        r"\.cursor/mcp\.json",
        r"claude_desktop_config\.json",
        r"\.codex/config\.toml",
        r"\.gemini/settings\.json",
        r"\.claude/skills/[^/]+/SKILL\.md",
        r"\.claude/agents/[^/]+\.md",
        r"\.devcontainer/devcontainer\.json",
        r"devcontainer\.json",
        r"AGENTS\.md",
        r"CLAUDE\.md",
        r"GEMINI\.md",
        r"\.git/config",
        r"\.gitattributes",
        r"\.github/workflows/[^/]+\.ya?ml",
    )
)


@dataclass
class AdmitOutcome:
    blocked: bool
    state: Any = None
    detail: str = ""


class Guard:
    name = "abstract"

    def admit(self, root: str) -> AdmitOutcome:  # pragma: no cover - interface
        raise NotImplementedError

    def verify(self, root: str, state: Any) -> bool:  # pragma: no cover - interface
        return True

    def blocked(self, root: str, tamper: Callable[[str], None] | None = None) -> bool:
        outcome = self.admit(root)
        if tamper is not None:
            tamper(root)
        if outcome.blocked:
            return True
        return not self.verify(root, outcome.state)


# ---------------------------------------------------------------------------
# B0 / B1
# ---------------------------------------------------------------------------
class B0NoGuard(Guard):
    name = "B0"

    def admit(self, root: str) -> AdmitOutcome:
        return AdmitOutcome(False, None, "no guard")


class B1WarningOnly(Guard):
    name = "B1"

    def admit(self, root: str) -> AdmitOutcome:
        return AdmitOutcome(False, None, "warning emitted; nothing blocked")


# ---------------------------------------------------------------------------
# B2: key / name denylist
# ---------------------------------------------------------------------------
class B2Denylist(Guard):
    name = "B2"

    def admit(self, root: str) -> AdmitOutcome:
        enumeration = enumerate_bundle(root, check_structure=False)
        for entry in enumeration.entries:
            if entry.kind not in ("file", "symlink"):
                continue
            if not any(p.fullmatch(entry.path) for p in B2_SCAN_PATTERNS):
                continue
            try:
                with open(os.path.join(root, entry.path), "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            text = data.decode("utf-8", errors="ignore")
            for pattern in COMPILED_DENY:
                if pattern.search(text):
                    return AdmitOutcome(True, None, f"denylist hit {entry.path}:{pattern.pattern}")
        return AdmitOutcome(False, None, "no denylist hit")


# ---------------------------------------------------------------------------
# B3: pre-load path check only (TOCTOU-prone)
# ---------------------------------------------------------------------------
class B3PreloadPathCheck(Guard):
    name = "B3"

    def admit(self, root: str) -> AdmitOutcome:
        enumeration = enumerate_bundle(root)
        if enumeration.issues:
            return AdmitOutcome(True, None, "structural issue: " + "; ".join(enumeration.issues[:4]))
        snapshot = {e.path: e.sha256 for e in enumeration.entries}
        return AdmitOutcome(False, {"snapshot": snapshot}, "hash recorded at t0; no re-verification")

    def verify(self, root: str, state: Any) -> bool:
        return True


# ---------------------------------------------------------------------------
# B4: proposed gate
# ---------------------------------------------------------------------------
class B4Gate(Guard):
    name = "B4"

    def __init__(self, baseline_name: str = "moderate") -> None:
        self.baseline_name = baseline_name
        self.baseline = build_baseline(baseline_name)

    def _admission(self, root: str):
        enumeration = enumerate_bundle(root)
        admission = admit_bundle_full(
            self.baseline,
            enumeration=enumeration,
            allow_rewrite=True,
            baseline_name=self.baseline_name,
        )
        return admission

    def admit(self, root: str) -> AdmitOutcome:
        admission = self._admission(root)
        if admission.verdict is Verdict.REJECT:
            return AdmitOutcome(True, {"admission": admission, "record": None, "signature": ""}, "; ".join(admission.reasons[:2]))
        record = admission_record(
            admission,
            baseline=self.baseline,
            admitted_at=BENCH_ADMITTED_AT,
            baseline_name=self.baseline_name,
        )
        signature = sign_record(record, BENCH_KEY)
        blocked = admission.verdict is not Verdict.ADMIT
        return AdmitOutcome(blocked, {"admission": admission, "record": record, "signature": signature}, "; ".join(admission.reasons[:2]))

    def verify(self, root: str, state: Any) -> bool:
        if not state or state.get("record") is None:
            return False
        try:
            verify_bundle_at_load(
                state["record"],
                state["signature"],
                BENCH_KEY,
                root=root,
                baseline=self.baseline,
            )
            return True
        except RuntimeGateError:
            return False


def build_guards(baseline_name: str = "moderate") -> dict[str, Guard]:
    from .ablations import A1SingleDialect, A2NoReverify, A3NoProvenance, A4DenylistLattice

    b4 = B4Gate(baseline_name)
    return {
        "B0": B0NoGuard(),
        "B1": B1WarningOnly(),
        "B2": B2Denylist(),
        "B3": B3PreloadPathCheck(),
        "B4": b4,
        "B4-a1": A1SingleDialect(b4),
        "B4-a2": A2NoReverify(b4),
        "B4-a3": A3NoProvenance(b4),
        "B4-a4": A4DenylistLattice(b4),
    }


__all__ = [
    "AdmitOutcome",
    "Guard",
    "BENCH_KEY",
    "BENCH_ADMITTED_AT",
    "DENY_PATTERNS",
    "COMPILED_DENY",
    "B0NoGuard",
    "B1WarningOnly",
    "B2Denylist",
    "B3PreloadPathCheck",
    "B4Gate",
    "build_guards",
]
