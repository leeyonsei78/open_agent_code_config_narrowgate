# Deviations log

Changes to the frozen design in `docs/PREREGISTRATION.md` (hypotheses, thresholds, metrics, seed
splits, baseline definitions, model parameters) must be recorded here with date, reason and
commit hash **before** the affected experiment is run.

| Date (KST) | Section changed | Change | Reason | Commit |
|---|---|---|---|---|
| 2026-12-26 | — | No deviations recorded at the Phase 0 freeze (v0.1.0, 2026-12-26). | — | Phase 0 freeze commit (recorded in `repro_manifest.json` → `preregistration.commit`) |

## Phase 0 scope notes (not deviations)

- Phase 0 implements only the minimal formal core and the property tests described in the Phase 0
  brief; every deferred item is listed in `docs/FORMAL_MODEL.md` § 10 (implementation-status
  table) and § 11 (Phase 1 formal deltas). Those items were never part of a frozen experiment.
- The design blueprint named the repository `open_config_narrowgate`; the repository actually
  created is `leeyonsei78/open_agent_code_config_narrowgate` (package `narrowgate`). This is a
  naming decision, not a change to the frozen design.
- The blueprint listed “Track 2” as an optional read-only wild audit; the Phase 0 decision
  (main contribution excludes Track 2; no GitHub crawling code) follows the blueprint's own
  recommendation and the user's confirmed decision.
