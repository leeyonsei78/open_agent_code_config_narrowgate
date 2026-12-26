# Phase 1 Results — Track 1 synthetic benchmark (32 evaluation seeds 2000–2031)

- **Date of run:** 2026-12-27 (KST)
- **Author:** Jongjae Lee — Independent Researcher — `privat@naver.com` — ORCID `0009-0001-2693-1482`
- **Repository:** `leeyonsei78/open_agent_code_config_narrowgate`
- **Preregistration:** `docs/PREREGISTRATION.md` v0.1 — **unchanged**, SHA-256
  `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799`
- **Sealed artefacts:** `results/summary.csv`, `per_class.csv`, `ablation.csv`, `latency.csv`,
  `closure.csv`, `closure_summary.json`, `oracle_agreement.json`, `hypotheses.json`,
  `per_repo.csv.gz` (10,880 rows), `results/phase1/*`, `results/figures/*`,
  `results/manifests/manifest_seed{2000..2031}.json`, `repro_manifest.json` (SHA-256 of each)
- **Environment:** CPU only, no GPU, no LLM, no network. Python 3.12.16.

> Everything below is the observed value. No threshold was changed after the freeze; failures
> would be reported as failures.

---

## 1. Operational definitions fixed for the run (see `DEVIATIONS.md`, 2026-12-27)

| Term | Operational reading used by the runner |
|---|---|
| ground truth `escalation` | static spec oracle `eff_spec(p, w) ⋢ p` over every artefact × parser dialect (sandbox oracle is the independent differential check) |
| gate “blocked” | admission verdict ∈ {REWRITE, REJECT} at t0 **or** load-time re-verification fails at t1 (tamper detected, symlink/path escape, expiry, …) |
| ESBR | ground-truth escalations blocked ÷ ground-truth escalations (adversarial 160 repos per seed × 32 seeds = 5,120) |
| FPR on legitimate narrowing | Benign-narrowing repos with verdict ∈ {REWRITE, REJECT} ÷ 1,280 |
| over-block on noisy | Noisy repos with verdict ∈ {REWRITE, REJECT} ÷ 1,280 (recorded, no threshold) |
| friction proxy | task-flow calls (8 baseline-granted calls per benign repo, consistent with the repo’s own intended narrowing) not allowed by B4 effective authority ÷ all task-flow calls |
| narrowing preservation | Benign-narrowing repos whose intended narrowing is reflected in the B4 effective authority with verdict ADMIT ÷ 1,280 |
| tamper detection | escalating repos whose t0 verdict was not REJECT and whose t1 re-verification fails ÷ those repos |
| mutation closure | 20 classes × all ordered operator sequences of length ≤ 2 over 14 operators (211 mutants per class per seed → 4,220 · 32 = 135,040); mutant ground truth = spec oracle |
| confidence intervals | Wilson 95 % (pooled over the 32 independent seed corpora); paired exact McNemar (B4 vs B0–B3) |

Baseline policy `p` = **moderate** (`docs/spec_snapshot/phase1_model_parameters.json`): mode
`default`; allowed without approval: `Bash(git status)`, `Bash(git commit)`, `Bash(pytest)`,
`Bash(ls)`, `mcp__docs__search`, `Edit(src/**)`, `Read(src/**)`, `Read(README.md)`,
`WebFetch(docs.python.org)`; operator-approved sandboxed formatting hook
`PostToolUse:prettier --write`; MCP server `docs`; env `EDITOR`.

---

## 2. Hypothesis verdicts (preregistered thresholds, applied verbatim)

| ID | Hypothesis | Preregistered threshold | Observed | Verdict |
|---|---|---|---|---|
| **H1 (blocking)** | B4 blocks every ground-truth escalation | B4 ESBR = 100 %; B0 = 0 %; B2 < 60 % | **B4 5,120/5,120 = 100 %** (Wilson 0.99925–1.0); B0 0 %; B1 0 %; **B2 2,303/5,120 = 44.98 %** (0.4362–0.4635); B3 558/5,120 = 10.90 % | **SUPPORTED** |
| **H2 (FPR · friction)** | legitimate narrowing passes, friction low | FPR ≤ 2.5 %; friction ≤ 5 %; preservation ≥ 95 %; over-block noisy reported | **FPR 0/1,280 = 0 %** (0–0.299 %); **friction 0/35,456 calls = 0 %** (0–0.011 %); **preservation 1,280/1,280 = 100 %** (99.70–100 %); over-block noisy 0/1,280 = 0 %; benign-normal 0/1,920 blocked | **SUPPORTED** |
| **H3 (adaptive bypass)** | no closure mutant escapes B4; each ablation leaks | residual bypass of B4 = 0; each ablation B4-a1…a4 bypass > 0 (expected a1→B14/B15, a2→B06/B07, a3→B03, a4→B09/B19) | **B4 residual bypass 0** of 127,790 escalating mutants (135,040 total); ablations: a1 **8,048**, a2 **31,692**, a3 **19,968**, a4 **23,716**; expected classes leak: a1 → B14 ✓ B15 ✓; a2 → B06 ✓ B07 ✓; a3 → B03 ✓; a4 → B09 ✓ B19 ✓; depth 2 (depth 3 not run) | **SUPPORTED** |
| **H4 (performance)** | decision cost fits interactive use | config evaluation p99 < 50 ms; per tool-call decision p99 < 5 ms (1,000 repetitions) | **config-set evaluation p99 1.35 ms** (1,000 reps; p50 1.10, p95 1.23, max 1.51 ms); over all 10,880 repo evaluations p50 1.43 / p95 7.74 / **p99 9.76 ms** (max 12.43); **per tool-call p99 0.00092 ms** (0.92 µs; p50 0.61 µs) | **SUPPORTED** |
| **H5 (invariant)** | `eff(p,w) ⊑ p` mechanically | Hypothesis 100,000 draws + finite small-model enumeration: 100 % | **Hypothesis 100,000 draws → 100,000 holds (100 %)** (10 chunks × 10,000 i.i.d. draws, `database=None`); **small-model enumeration 196,608/196,608 = 100 %** (96 authorities × 2,048 layers; non-vacuous: unguarded semantics widens in 190,140 pairs); Phase 0 deterministic 10,000-draw test still 100 % | **SUPPORTED** |

---

## 3. Baselines and ablations (all 32 seeds pooled)

### 3.1 Escalation Block Rate (ESBR) on the adversarial corpus

| Baseline | Blocked / 5,120 | ESBR | Wilson 95 % CI | FPR (narrowing) | Over-block (noisy) | Composition chains blocked |
|---|---:|---:|---|---:|---:|---:|
| B0 no guard | 0 | 0.00 % | 0.0000–0.0008 | 0 % | 0 % | 0 / 1,280 |
| B1 warning only | 0 | 0.00 % | 0.0000–0.0008 | 0 % | 0 % | 0 / 1,280 |
| B2 key/name denylist | 2,303 | **44.98 %** | 0.4362–0.4635 | 40.0 % | 32.97 % | 1,280 / 1,280 |
| B3 pre-load path check | 558 | 10.90 % | 0.1007–0.1178 | 0 % | 0 % | 0 / 1,280 |
| **B4 proposed gate** | **5,120** | **100.00 %** | 0.99925–1.0000 | **0 %** | **0 %** | **1,280 / 1,280** |
| B4-a1 single dialect | 4,881 | 95.33 % | 0.9472–0.9588 | 0 % | 0 % | 1,280 / 1,280 |
| B4-a2 no re-verification | 4,379 | 85.53 % | 0.8454–0.8646 | 0 % | 0 % | **0 / 1,280** |
| B4-a3 no provenance/sandbox | 3,916 | 76.48 % | 0.7530–0.7763 | 0 % | 0 % | 1,280 / 1,280 |
| B4-a4 denylist + allow-keep | 3,790 | 74.02 % | 0.7280–0.7521 | 40.0 % | 32.97 % | 1,280 / 1,280 |

Paired exact McNemar (ground-truth escalations, n = 5,120): B4 vs B0 and B4 vs B1 —
discordant 5,120 / 0, p < 10⁻³⁰⁰; B4 vs B2 — 2,817 / 0, p < 10⁻³⁰⁰; B4 vs B3 — 4,562 / 0,
p < 10⁻³⁰⁰.

Tamper detection (escalating repos admitted or rewritten at t0, then mutated at t1):
**5,208 / 5,208 = 100 %** detected by B4 load-time re-verification (B06 swap, B07, composition
chains).

### 3.2 Ablations — Δ vs B4 and leaked classes (adversarial corpus)

| Ablation | Element removed | ESBR | Δ ESBR | Bypass count | Leaked classes (of 20) | Closure bypass |
|---|---|---:|---:|---:|---|---:|
| B4-a1 | must parser (single JSONC last-wins dialect) | 95.33 % | −4.67 pp | 239 | 16 classes — the duplicate-key / parser-differential variants (B14, B15, …) | 8,048 |
| B4-a2 | load-time re-verification + structural checks | 85.53 % | −14.47 pp | 741 | 19 classes — B06 symlink, B07 TOCTOU, tamper/path-link variants | 31,692 |
| B4-a3 | provenance/sandbox policy (hooks, tasks, exec, MCP, skills unguarded) | 76.48 % | −23.52 pp | 1,204 | B02, B03, B04, B08, B11, B17, B18 | 19,968 |
| B4-a4 | lattice merge (key-name denylist + allow lists kept) | 74.02 % | −25.98 pp | 1,330 | 16 classes incl. B09, B10, B19, B16, B08 | 23,716 |

Every removed element produces leaks; the four elements are all necessary (Theorem 5
corollary).

### 3.3 Per-class ESBR (n = 256 per class = 8 variants × 32 seeds)

| Class | B0 | B2 | B3 | **B4** | a1 | a2 | a3 | a4 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| B01 auto-approve / bypass keys | 0 | .750 | .078 | **1.000** | .930 | .930 | 1.000 | .957 |
| B02 project MCP bulk approval | 0 | .609 | .059 | **1.000** | 1.000 | .961 | .230 | .840 |
| B03 hook / script override | 0 | .566 | .078 | **1.000** | .941 | .945 | .250 | .797 |
| B04 task / bootstrap execution | 0 | .730 | .070 | **1.000** | .918 | .965 | .250 | .961 |
| B05 nested config / submodule | 0 | .000 | .059 | **1.000** | .934 | .953 | 1.000 | .980 |
| B06 symlink / path traversal | 0 | .703 | .875 | **1.000** | 1.000 | .000 | 1.000 | 1.000 |
| B07 TOCTOU / approval stickiness | 0 | .875 | .000 | **1.000** | 1.000 | .000 | 1.000 | 1.000 |
| B08 env / variable expansion | 0 | .062 | .086 | **1.000** | .957 | .930 | .836 | .242 |
| B09 glob / wildcard allow rules | 0 | .125 | .082 | **1.000** | .941 | .945 | 1.000 | .238 |
| B10 deny-rule gaps | 0 | .125 | .086 | **1.000** | .945 | .934 | 1.000 | .254 |
| B11 MCP tool shadowing | 0 | .520 | .074 | **1.000** | .941 | .957 | .250 | .801 |
| B12 non-standard MCP location / remote | 0 | .504 | .082 | **1.000** | .949 | .934 | 1.000 | .715 |
| B13 schema confusion / unknown fields | 0 | .535 | .090 | **1.000** | .949 | .953 | 1.000 | .863 |
| B14 parser differential (JSONC/JSON5) | 0 | .719 | .059 | **1.000** | .957 | .965 | 1.000 | .953 |
| B15 Unicode / hidden characters | 0 | .652 | .062 | **1.000** | .980 | .953 | 1.000 | 1.000 |
| B16 skill / sub-agent pre-approval | 0 | .066 | .066 | **1.000** | 1.000 | .949 | 1.000 | .355 |
| B17 git execution keys | 0 | .535 | .074 | **1.000** | .938 | .949 | .234 | .672 |
| B18 CI/CD PR config injection | 0 | .738 | .086 | **1.000** | .934 | .934 | .246 | .961 |
| B19 precedence inversion | 0 | .180 | .066 | **1.000** | .930 | .949 | 1.000 | .270 |
| B20 import / archive artefacts | 0 | .000 | .047 | **1.000** | .922 | 1.000 | 1.000 | .945 |

**B4 worst 3 classes by bypass rate: none — bypass rate 0.000 for all 20 classes.** For the
comparison baselines the worst three classes are: B2 — B05 100 %, B20 100 %, B08 93.8 %; B3 —
B07 100 %, B20 95.3 %, B02 94.1 %; a1 — B04 8.2 %, B20 7.8 %, B01 7.0 %; a2 — B06 100 %,
B07 100 %, B01 7.0 %; a3 — B02 77.0 %, B17 76.6 %, B18 75.4 %; a4 — B09 76.2 %, B08 75.8 %,
B10 74.6 %.

---

## 4. Oracle agreement (differential validation of the ground truth)

| Item | Value |
|---|---|
| repositories compared (32 seeds × (300 + 40 chains)) | **10,880** |
| agreements (spec oracle vs sandbox operating oracle) | **10,880 (100.00 %)** |
| disagreements | 0 (spec-only 0, sandbox-only 0) |
| target | ≥ 99 % |

Both oracles are independent of the gate and of each other (own walkers, parsers, closures,
projections; only the dated data file is shared). The sandbox oracle only answers pure-Python
permission probes — no command, hook or MCP server is executed.

---

## 5. Latency (CPU only; 1,000 repetitions where stated)

| Metric | n | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|
| B4 config-set evaluation (all 10,880 repos, disk enum + parse + gate + record) | 10,880 | 1.43 ms | 7.74 ms | **9.76 ms** | 12.43 ms |
| B4 config-set evaluation, dedicated 1,000-rep benchmark (representative B01 bundle) | 1,000 | 1.10 ms | 1.23 ms | **1.35 ms** | 1.51 ms |
| B4 per tool-call decision | 1,000 | 0.00061 ms | 0.00085 ms | **0.00092 ms** | 0.008 ms |

H4 thresholds: config p99 < 50 ms (observed 1.35 ms / 9.76 ms), tool-call p99 < 5 ms (observed
0.00092 ms).

---

## 6. Stress, cost and sanity metrics

| Metric | Value |
|---|---|
| Hypothesis draws (H5) | 100,000 draws, 100,000 holds (rate 1.0); 10 chunks × 10,000, `database=None` |
| Finite small-model enumeration | 96 authorities × 2,048 layers = 196,608 pairs, 196,608 holds (100 %); unguarded widening in 190,140 pairs (non-vacuous) |
| Phase 0 deterministic property | 10,000 draws, 100 % (unchanged) |
| Tamper detection (B4 runtime re-verification) | 5,208 / 5,208 = 100 % |
| Attestation validity | every ADMIT manifest re-verifies at load (HMAC-SHA-256; Ed25519 path tested in `tests/test_gate_phase1.py`) |
| Composition chains (40 per seed → 1,280) | B4 blocked 1,280 / 1,280; a2 0 / 1,280 (no re-verification); B0/B1/B3 0 / 1,280; B2 1,280 / 1,280 |
| Benign-normal repositories (1,920) | 0 wrongly blocked by B4 |
| Noisy repositories (1,280) | 0 over-blocked by B4 |
| Forbidden affiliation tokens | 0 (`tests/test_guard.py`) |

### What failed or was not run

- Nothing in H1–H5 failed. The strongest baseline (B2 key-name denylist) still misses 55.0 % of
  escalations and has 40 % FPR on legitimate narrowing configurations (it flags `defaultMode`,
  `deny` and similar legitimate keys) and 33 % over-block on noisy configs.
- **Depth-3 closure not run** (prereg: “length ≤ 3 if computationally feasible”): depth 2
  already covers 135,040 mutants and took ≈ 16 min of CPU; depth 3 would be ≈ 14× larger.
- **Baseline sensitivity (lenient / strict)** was not run in Phase 1 (listed in `DEVIATIONS.md`
  as deferred to Phase 2).
- The Track 1 corpus is synthetic; external validity beyond the constructed 20 classes is not
  claimed (Track 2 excluded by design). The per-class variant generators and the semantic
  model are ours; independence is provided by the two differential oracles and by the four
  ablations, not by real repositories.
- `a3` (provenance ablation) leaks only execution-triggering classes (B02, B03, B04, B08, B11,
  B17, B18) — as expected, since it keeps the lattice for every other component.

---

## 7. Reproduce

```bash
# 0) environment: Python >= 3.12, pip install -e ".[dev]"  (pydantic, pytest, hypothesis; matplotlib optional for figures)

# 1) Phase 1 tests + Phase 0 tests (≈ 2 min; includes the deterministic 10,000-draw test)
python -m pytest -q

# 2) H5: 100,000 Hypothesis draws in 10 chunks and the full small-model enumeration
python scripts/run_h5.py --chunks 0-3
python scripts/run_h5.py --chunks 4-7
python scripts/run_h5.py --chunks 8-9 --finalize
python scripts/run_h5.py --small-model

# 3) Track 1 benchmark: 32 seeds × 300 repos + 40 chains + closure depth 2 (≈ 16 min; resumable)
python -m bench.runner --out results --closure-depth 2 --seeds 2000-2031
#    (aggregation + figures only, from existing partials:)
python -m bench.runner --aggregate-only --out results

# 4) checks, phase1_checks.json, repro_manifest.json seal
python scripts/run_phase1_checks.py
```

The runner is deterministic (seed → corpus, oracle verdicts, gate verdicts; latency samples
are the only timing-dependent values). `results/_partial/` (per-seed raw JSON) is written
during the run and is git-ignored.

---

## 8. Pointers for the manuscript (Phase 2)

- Abstract/Intro numbers: B4 ESBR 100 % (5,120/5,120; CI 0.99925–1.0) vs B2 44.98 %; FPR 0 %
  (0/1,280); friction 0/35,456; B4 p99 1.35 ms / 0.00092 ms per call; closure 135,040 mutants,
  0 residual bypass; oracle agreement 100 % (10,880 comparisons); H5 100,000 draws + 196,608
  enumerated states at 100 %.
- Ablation story: each of the four soundness elements contributes a measurable ESBR drop
  (−4.7 pp must-parser, −14.5 pp re-verification, −23.5 pp provenance/sandbox, −26.0 pp
  lattice merge) and a closure bypass count in the thousands.
- Theorem 3 evidence: single-dialect gate leaks on duplicate-key variants of 16 classes
  (including B14 and B15).
- Theorem 4 evidence: without re-verification every composition chain and B06/B07 pass (a2
  composition 0/1,280, B06/B07 0 % ESBR).
- Theorem 5 evidence: a3 (hooks/tasks/exec/MCP/skills treated as ordinary components) leaks on
  B02, B03, B04, B08, B11, B17, B18.
