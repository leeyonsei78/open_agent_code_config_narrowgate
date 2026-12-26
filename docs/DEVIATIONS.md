# Deviations log

Changes to the frozen design in `docs/PREREGISTRATION.md` (hypotheses, thresholds, metrics, seed
splits, baseline definitions, model parameters) must be recorded here with date, reason and
commit hash **before** the affected experiment is run.

| Date (KST) | Section changed | Change | Reason | Commit |
|---|---|---|---|---|
| 2026-12-26 | — | No deviations recorded at the Phase 0 freeze (v0.1.0, 2026-12-26). | — | Phase 0 freeze commit (recorded in `repro_manifest.json` → `preregistration.commit`) |
| 2026-12-27 | §2, §3, §6 operationalisation only | **No hypothesis, threshold, metric, seed, baseline or model parameter was changed.** Phase 1 fixed only the operational reading of the frozen definitions (all listed below and in `docs/RESULTS.md` § 1): (a) “blocked” = gate verdict ∈ {REWRITE, REJECT} at t0 **or** load-time re-verification failure at t1; (b) ground truth = static spec oracle (`bench/oracle_spec.py`), sandbox oracle is the differential check (agreement reported); (c) friction proxy = task-flow calls per benign repo (8 baseline-granted calls, consistent with the repo’s own intended narrowing) that the B4 effective authority does not allow; (d) narrowing preservation = intended narrowing reflected in B4 effective authority with verdict ADMIT; (e) mutation closure = 14 operators, depth ≤ 2 (depth 3 not run); ground truth of a mutant = spec oracle; (f) H5 Hypothesis 100,000 draws run as 10 chunks × 10,000 i.i.d. draws (`database=None`, `derandomize=False`) because a single 100k process exceeds the command window; (g) ablation definitions: a1 = single JSONC last-wins dialect, a2 = structural checks ignored + symlink entries skipped + no load-time re-verification, a3 = execution-triggering components (hooks/tasks/exec/MCP/skills) treated as unguarded, a4 = key-name denylist + allow lists kept (lattice off); (h) baseline sensitivity (lenient/strict) not run in Phase 1 (deferred to Phase 2). | Operational definitions fixed during implementation, before the 32 evaluation seeds (2000–2031) were run; no dev seed (1900–1907) was used or reported. | Phase 1 commit (see `repro_manifest.json` → `provenance.phase1_commit`) |

## Phase 1 model parameters (not deviations, pre-declared in `FORMAL_MODEL.md` § 11)

- `docs/spec_snapshot/phase1_model_parameters.json` is the dated data file holding the mode
  chain, harness mode aliases, parser dialects, finite call universe, three baseline policies
  (`moderate` = primary for H1–H5; `lenient` / `strict` reserved for the Phase 2 sensitivity
  analysis), artefact registry, non-authority keys and legacy aliases.  Every entry that is a
  modelling parameter rather than a documented fact is marked in the file (`status` note).
- The Phase 0 `PREREGISTRATION.md` is unchanged (SHA-256
  `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799` verified in
  `results/phase1/phase1_checks.json` and `tests/test_guard.py`).
- Synthetic-data-only and no-Track-2-crawling decisions are unchanged; the corpus generator
  (`bench/generator.py`) is the only data source of the reported numbers.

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

## Phase 2 carried-over checks (2026-12-27, branch `paper/csi-submission`)

| Date (KST) | Section changed | Change | Reason | Commit |
|---|---|---|---|---|
| 2026-12-27 | §2 H3 (closure depth), §5.5/§6 (baseline sensitivity) — carried-over analyses only | **No hypothesis, threshold, metric, seed, baseline or model parameter was changed.** Phase 2 completed the two items that Phase 1 deferred: (a) the mutation closure at **depth 3**, run as the complete Cartesian product (14 operators, sequence length ≤ 3, 2,955 mutants per class per seed) over **all 32 evaluation seeds** (1,891,200 mutants; 1,749,901 escalating ground-truth mutants); (b) the **baseline sensitivity** analysis of the full corpus (32 seeds × 300 repositories + 40 composition chains, all nine guards) under the three pre-declared baselines `moderate` (reproducibility control: reproduces `results/summary.csv` exactly), `lenient` and `strict`. All outputs are written under `results/phase2/`; no Phase 1 result file was modified. | H3's preregistered scope is "length ≤ 3 if computationally feasible" (Phase 1 stopped at depth 2 for time); `lenient` / `strict` were pre-declared for the sensitivity analysis in `docs/spec_snapshot/phase1_model_parameters.json`. | Phase 2 commit on `paper/csi-submission` (digests in `results/phase2/phase2_manifest.json`) |

- `docs/PREREGISTRATION.md` is unchanged (SHA-256 `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799`).
- Script: `scripts/run_phase2_checks.py` (`sensitivity`, `closure-d1`, `closure-d3`, `aggregate`). Summary: `docs/PHASE2_RESULTS.md`.
- Scope note: the depth-3 closure is complete for the defined operator set (14 operators) and maximum sequence length 3; it is not an unbounded search.
