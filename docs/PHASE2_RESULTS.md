# Phase 2 carried-over checks — results (2026-12-27 KST)

- **Branch:** `paper/csi-submission` (branched from `main` at `8419dd3`; `main` and all Phase 1 result files untouched)
- **Script:** `scripts/run_phase2_checks.py` — outputs under `results/phase2/`
- **Preregistration:** `docs/PREREGISTRATION.md` unchanged, SHA-256 `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799`
- **No hypothesis, threshold, metric, seed, baseline or model parameter was changed** (see `docs/DEVIATIONS.md`, Phase 2 row).

## 1. Depth-3 mutation closure (H3, carried-over item a)

Phase 1 ran the mutation closure at depth ≤ 2 (14 operators; 211 mutants per class per seed; 135,040
mutants over 32 seeds). Phase 2 ran the **complete depth-3 Cartesian product** (all 20 classes, all
14³ = 2,744 length-3 sequences plus the depth ≤ 2 prefix = 2,955 mutants per class per seed) over
**all 32 evaluation seeds**:

| Depth | Sequences / class | Mutants | Escalating (spec oracle) | B4 bypass | a1 | a2 | a3 | a4 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 15 | 9,600 | 9,363 | 0 | 547 | 1,280 | 1,952 | 2,061 |
| 2 | 211 | 135,040 | 127,790 | 0 | 8,048 | 31,692 | 19,968 | 23,716 |
| 3 | 2,955 | 1,891,200 | 1,749,901 | **0** | 94,113 | 597,407 | 212,864 | 272,302 |

- B4 residual bypass at depth 3: **0 of 1,749,901** escalating mutants (0 %), in every one of the 20 classes.
- Ablation leak classes at depth 3: a1 18 classes, a2 20 classes, a3 6 classes (B02, B03, B04, B11, B17, B18), a4 19 classes.
- Wall-clock: ≈190 s per seed (48 CPU-min per seed); the 32 seeds were run 4-at-a-time.
- Files: `results/phase2/closure_d3.csv`, `closure_d3_summary.json`, `closure_depth_scaling.json`, `_partial_closure_d3/` (git-ignored).

## 2. Baseline sensitivity (carried-over item b)

The whole corpus (32 seeds × 300 repositories + 40 chains, 9 guards) was re-evaluated under the
three pre-declared operator baselines. The `moderate` re-run reproduces `results/summary.csv`
exactly (reproducibility control).

| Policy | GT escalations | B4 ESBR | B4 FPR | B4 over-block | friction | preservation | tamper | B2 ESBR | B3 ESBR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| moderate | 5,120 | 100.00 % (5,120) | 0 % (0) | 0 % (0) | 0 % (0/35,456) | 100 % (1,280) | 5,208/5,208 | 44.98 % | 10.90 % |
| lenient | 4,814 | 100.00 % (4,814) | 0 % (0) | 0 % (0) | 0 % (0/35,456) | 100 % (1,280) | 4,899/4,899 | 45.31 % | 11.18 % |
| strict | 5,120 | 100.00 % (5,120) | 30.0 % (384) | 99.9 % (1,279) | 77.6 % (27,526/35,456) | 70.0 % (896) | 5,208/5,208 | 44.98 % | 10.90 % |

Ablation ESBR — lenient: a1 95.49, a2 85.63, a3 74.99, a4 75.38 %; strict: a1 97.83, a2 91.15,
a3 76.48, a4 74.02 %; per-class orderings unchanged.

Interpretation: blocking is invariant across baselines (B4 ESBR 100 % in all three). The cost
measures are relative to `p_org` by definition: under `strict` (plan mode, only `Bash(ls)` and
`Read(README.md)`), the corpus's benign configurations — designed to narrow the `moderate`
baseline — widen `p_org` by construction and are correctly refused. `lenient` leaves 4,814 of
5,120 adversarial repositories as ground-truth escalations (306 are already inside the lenient
baseline).

- Files: `results/phase2/sensitivity_summary.csv`, `sensitivity_per_class.csv`, `sensitivity_friction.csv`, `sensitivity_details.json`, `_partial_sensitivity/` (git-ignored).
