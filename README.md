# open_agent_code_config_narrowgate

**A Narrowing-Only Conformance Contract for AI Coding-Agent Configuration: Formal Semantics,
Import-Boundary Gate, and Adaptive Bypass Evaluation**

- **Stage:** Phase 1 complete (v0.2.0) — gate rules R1–R9, full must-parser set, closed-world
  bundle enumeration, runtime re-verification, attestation (HMAC / Ed25519), CLI, and the
  Track 1 synthetic benchmark (32 evaluation seeds 2000–2031) have been run and sealed.
  Phase 0 (design freeze, 2026-12-26) is unchanged. Phase 2 = manuscript.
- **Author:** Jongjae Lee — Independent Researcher — `privat@naver.com` — ORCID [`0009-0001-2693-1482`](https://orcid.org/0009-0001-2693-1482)
- **Repository:** <https://github.com/leeyonsei78/open_agent_code_config_narrowgate>
- **License:** source code Apache-2.0 (`LICENSE`); synthetic data and corpora CC-BY-4.0 (`LICENSE-DATA`)
- **Target journal (1st choice):** Computer Standards & Interfaces (Elsevier, `$0` subscription route) —
  framed as a **Narrowing-Only Configuration Trust Contract** (standard proposal + conformance test suite).

---

## One-line contribution

> To our knowledge, this is the first formalization and mechanically verified enforcement of
> layered, repository-controlled AI coding-agent configuration as an untrusted policy layer: we
> characterize when load-time configuration merging is narrowing-only, define sound semantics
> under multi-parser ambiguity, introduce a content-bound admission gate for repository import
> across trust boundaries (including R&D-to-air-gapped financial networks), and evaluate them
> with an adaptive bypass benchmark and measured cost.

## What this is

Repository-committed configuration files (`.claude/settings.json`, `.vscode/settings.json`,
`.mcp.json`, hooks, skills, tasks, `.git/config`, CI workflows, …) can widen the authority of an
AI coding agent before the developer consents (CVE-2025-53773, CVE-2026-33068; OWASP AI Agent
Security Cheat Sheet, 2026-12-09 commit `ef4e12b9`). OWASP now states the principle — repository
configuration “may narrow tool permissions, but must not widen them, change the permission mode,
or take effect before the user trusts the workspace” — as prose. This project turns that
sentence into a **conformance contract**: an authority lattice, narrowing-only merge semantics
(Theorems 1–5), sound must-parse semantics, a content-bound import gate, and an adaptive
bypass benchmark.

**Two layers of scope**

1. **Layer 1 (general):** any open-source / academic / enterprise workflow — `git clone` → an AI
   coding agent, CI runner or agentic PR reviewer opens the repository.
2. **Layer 2 (high-stakes deployment case):** a financial-sector R&D network (internet allowed)
   → inter-network transfer / import gateway → closed internal network (data centre), where
   existing controls inspect source-code vulnerabilities, malware and integrity but not the
   *authority* that repository dotfiles grant to an agent.

**Track 2 (wild GitHub crawling) is excluded** from the main contribution: no crawling code in
this repository; only already published aggregate data are cited.

---

## Phase 1 results at a glance (32 seeds × 300 synthetic repositories + 40 chains each)

| Hypothesis | Threshold | Observed | Verdict |
|---|---|---|---|
| **H1** blocking | B4 ESBR 100 %; B0 0 %; B2 < 60 % | **B4 5,120/5,120 = 100 %** (CI 0.99925–1.0); B0/B1 0 %; **B2 44.98 %**; B3 10.90 % | **supported** |
| **H2** false positives / friction | FPR ≤ 2.5 %; friction ≤ 5 %; preservation ≥ 95 % | **FPR 0/1,280 = 0 %**; **friction 0/35,456 = 0 %**; **preservation 100 %**; over-block noisy 0 % | **supported** |
| **H3** adaptive bypass | B4 residual bypass 0; each ablation > 0 | **B4 0 / 127,790** escalating closure mutants (135,040 total); a1 8,048 · a2 31,692 · a3 19,968 · a4 23,716 | **supported** |
| **H4** performance | config p99 < 50 ms; per-call p99 < 5 ms | **p99 1.35 ms** (1,000 reps; 9.76 ms over all 10,880 repos); **per-call 0.00092 ms** | **supported** |
| **H5** invariant | 100,000 draws + small-model enumeration, 100 % | **100,000 / 100,000 draws**; **196,608 / 196,608 enumerated states** | **supported** |

Additional numbers: oracle agreement **100 %** (10,880 comparisons, 0 disagreements); tamper
detection **5,208 / 5,208 = 100 %**; composition chains blocked **1,280 / 1,280**; ablation ESBR
a1 95.33 % · a2 85.53 % · a3 76.48 % · a4 74.02 % (Δ −4.7 / −14.5 / −23.5 / −26.0 pp).
`sha256(docs/PREREGISTRATION.md)` unchanged: `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799`.
Full tables: [`docs/RESULTS.md`](docs/RESULTS.md); sealed hypotheses: `results/hypotheses.json`.

---

## Phase 2 (2026-12-27, branch `paper/csi-submission`) — manuscript and carried-over checks

- **Carried-over checks** (`scripts/run_phase2_checks.py`, outputs in `results/phase2/`, summary `docs/PHASE2_RESULTS.md`):
  depth-3 mutation closure over all 32 evaluation seeds (1,891,200 mutants; 1,749,901 escalating; B4 bypass **0**) and
  baseline sensitivity under the three pre-declared baselines (`moderate` reproduces `results/summary.csv` exactly;
  `lenient`: B4 ESBR 100 % of 4,814; `strict`: B4 ESBR 100 % of 5,120, with relative cost measures reported).
  No Phase 1 file was modified; `docs/DEVIATIONS.md` records the Phase 2 row.
- **CSI manuscript package** in `paper/`: `manuscript_csi.md` → `manuscript_csi.docx` (19 tables, 8 figures at 15.5 cm,
  46 references), `highlights_csi.docx`, `cover_letter_csi.docx`, `declarations_csi.docx`, `figures_csi/Figure_1..8.png`.
  Build: `python paper/build_docx_csi.py`; verify: `python paper/verify_csi_submission.py` (ALL CHECKS PASSED,
  0 table mismatches, 0 forbidden-string hits). Submission history: `paper/docs/SUBMISSION_HISTORY.md`.

---

## Phase 1 deliverables

### Gate (`narrowgate/`)

- **R1–R9 complete** (`gate/rules.py`): R1 allow-list intersection/ignore · R2 mode/scalar meet ·
  R3 restriction-allowlist provenance · R4 asymmetric list union · R5 execution-triggering
  components need provenance+sandbox (operator-approved baseline atoms only) · R6 unknown
  keys/types fail closed · R7 must-semantics over every dialect · R8 load-time digest
  re-verification, path normalisation, case collisions · R9 closed-world bundle enumeration.
- **Parsers** (`parsers/`): JSON/JSONC/JSON5 (own recursive-descent JSON5), TOML (`codex`),
  YAML subset + Markdown front-matter (`skills`/`agents`/`AGENTS.md`), git-config,
  gitattributes, CI workflows; must-parse dialects: duplicate-key first/last, UTF-8 / UTF-8-BOM
  / UTF-16-BOM, Unicode NFC + format-character stripping, lenient schema (aliases, snake_case,
  flat dotted keys, scalar coercions).
- **Semantic closure** (`closure.py`): `Bash(prefix:*)` incl. compound-command bypass, globs
  `Edit(src/**)`, `WebFetch(domain)`, `mcp__srv__*`; per-tool-call decision.
- **Closed-world enumeration** (`artifacts.py`): hidden files, nested repositories
  (`**/.git/config`), submodules, symlinks, hard links, archives (zip/tar, nested, zip-slip
  path escapes), case collisions, bundle digest.
- **Admission gate** (`gate/admission.py`): `Admit / Rewrite / Reject` over the bundle-level
  `A_must`; structured reasons; content-bound `AdmissionRecord` (bundle digest, authority cap,
  baseline digest, policy digest, gate/parser version, expiry, artefact list).
- **Runtime wrapper** (`gate/runtime.py`): `O_NOFOLLOW` FD-hash read, `verify_bundle_at_load`
  (signature, expiry, bundle digest, artefact hashes, cap ⊑ baseline, structural issues),
  fail-closed; HMAC-SHA-256 default + Ed25519 option.
- **Policy** (`policy.py` + `docs/spec_snapshot/phase1_model_parameters.json`): `moderate`
  (primary), `lenient`, `strict` baselines.
- **CLI** (`cli.py`): `narrowgate admit|scan|verify|explain` (exit 0 admit, 3 rewrite, 2 reject).
- **`managedSourcesBehavior`** (`first-wins` vs `merge`), `env_pair` integration, closure-based
  merge, H5 **100,000 draws + 196,608-state enumeration**.

### Benchmark (`bench/`)

- **Generator** (`generator.py`): 300 repositories per seed — Benign-normal 60 · Benign-narrowing
  40 · Noisy 40 · Adversarial 160 (20 classes B01–B20 × 8 variants: representative, evasive,
  nested, env, jsonc, dupkey, bom_unicode, path_link) + 40 two-step composition chains;
  `results/manifests/manifest_seed*.json` records `repo_id, class, variant, seed,
  planted_authority_delta`.
- **Independent oracles**: `oracle_spec.py` (static spec-derived evaluator, own code, no shared
  code with the gate) and `oracle_sandbox.py` (operating oracle: loader stub + harmless
  permission probes, nothing executed). Agreement 100 %.
- **Baselines** (`baselines/`): B0 no guard · B1 warning only · B2 key-name denylist · B3
  pre-load path check (TOCTOU-prone) · **B4 proposed gate** · ablations a1 single dialect, a2 no
  re-verification, a3 no provenance/sandbox, a4 denylist + allow-keep.
- **Mutators** (`mutators/`): 14 operators and the length-≤2 composition closure (best-response
  search; 4,220 mutants per class seed).
- **Runner** (`runner.py`): CSVs, figures (PNG/PDF), Wilson CIs, exact McNemar, latency,
  closure, hypotheses — `results/hypotheses.json`.

---

## Reproduce

Requires Python ≥ 3.12. Minimal dependencies: `pydantic` (runtime), `pytest` + `hypothesis`
(dev); `matplotlib` optional for figures, `cryptography` optional for Ed25519.

```bash
# full test suite (Phase 0 + Phase 1; includes the deterministic 10,000-draw property test, ~2 min)
python -m pytest -q

# Phase 0 checks (unchanged): writes results/phase0/phase0_checks.json
python scripts/run_phase0_checks.py

# H5: 100,000 Hypothesis draws in 10 chunks + full small-model enumeration (results/phase1/)
python scripts/run_h5.py --chunks 0-3 && python scripts/run_h5.py --chunks 4-7
python scripts/run_h5.py --chunks 8-9 --finalize && python scripts/run_h5.py --small-model

# Track 1 benchmark: 32 evaluation seeds with closure depth 2 (~16 min; resumable per seed)
python -m bench.runner --out results --closure-depth 2 --seeds 2000-2031
python -m bench.runner --aggregate-only --out results      # aggregation + figures only

# checks + seal (runs pytest, writes results/phase1/phase1_checks.json, updates repro_manifest.json)
python scripts/run_phase1_checks.py
```

### Results recorded on 2026-12-27 (KST)

| Check | Result |
|---|---|
| `pytest` | see `results/phase1/phase1_checks.json` (all Phase 0 + Phase 1 tests pass) |
| Hypothesis H5 | **100,000 draws, 100,000 holds (100 %)** (10 × 10,000, `database=None`) |
| Small-model enumeration (H5) | 196,608 states, 100 % invariant, non-vacuous (190,140 unguarded widenings) |
| Phase 0 deterministic property | 10,000 draws, 100 % (unchanged) |
| `sha256(docs/PREREGISTRATION.md)` | `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799` (unchanged) |
| H1–H5 | all supported (values in `docs/RESULTS.md` § 2) |
| Oracle agreement | 10,880 / 10,880 = 100 % |
| Forbidden affiliation tokens | 0 (`tests/test_guard.py`) |
| Author metadata | `Jongjae Lee`, `Independent Researcher`, ORCID `0009-0001-2693-1482` in README, CITATION.cff, PREREGISTRATION, FORMAL_MODEL, THREAT_MODEL, repro_manifest |

---

## Repository layout

```
open_agent_code_config_narrowgate/
├─ README.md · LICENSE (Apache-2.0) · LICENSE-DATA (CC-BY-4.0) · CITATION.cff
├─ pyproject.toml · repro_manifest.json
├─ docs/
│  ├─ PREREGISTRATION.md · PREREGISTRATION.sha256   (v0.1 frozen, unchanged)
│  ├─ THREAT_MODEL.md · FORMAL_MODEL.md · DEVIATIONS.md · RESULTS.md
│  └─ spec_snapshot/                                  (2026-12-26 sources + phase1_model_parameters.json)
├─ narrowgate/
│  ├─ lattice.py · closure.py · merge.py · policy.py · params.py
│  ├─ artifacts.py            # closed-world enumeration (R9)
│  ├─ parsers/                # must.py · dialects.py · json5.py · yaml_lite.py · gitconfig.py
│  ├─ gate/                   # admission.py · runtime.py · rules.py
│  ├─ attest/                 # manifest.py · verify.py (HMAC / Ed25519, expiry, artefacts)
│  └─ cli.py                  # narrowgate admit|scan|verify|explain
├─ bench/
│  ├─ generator.py · oracle_spec.py · oracle_sandbox.py · runner.py
│  ├─ baselines/              # B0–B4 + ablations a1–a4
│  └─ mutators/               # 14 operators + length-≤2 closure
├─ tests/                     # 122 tests passing + 3 slow H5 tests (env-gated), Phase 0 + Phase 1
├─ scripts/                   # run_phase0_checks.py · run_h5.py · run_phase1_checks.py
└─ results/                   # phase0/ · phase1/ · summary/per_class/ablation/latency/closure CSVs
                              # oracle_agreement.json · hypotheses.json · per_repo.csv.gz · figures/ · manifests/
```

## Document index

- [`docs/RESULTS.md`](docs/RESULTS.md) — H1–H5 verdict table, ESBR by baseline, per-class matrix, ablation Δ, latency, oracle agreement.
- [`docs/FORMAL_MODEL.md`](docs/FORMAL_MODEL.md) — lattice, key kinds, Definitions 4.1–4.3, Theorems 1–5, Phase 1 status.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — assets, actors, trust boundaries, CVE anchors, B01–B20.
- [`docs/PREREGISTRATION.md`](docs/PREREGISTRATION.md) — H1–H5, thresholds, metrics, seeds 2000–2031, baselines.
- [`docs/DEVIATIONS.md`](docs/DEVIATIONS.md) — deviations log (no threshold changed; Phase 1 operationalisation).
- [`docs/spec_snapshot/README.md`](docs/spec_snapshot/README.md) — dated source snapshot + Phase 1 model-parameter data.
- [`repro_manifest.json`](repro_manifest.json) — SHA-256 seal of the frozen artefacts, results and checks.

## Guard checks

`tests/test_guard.py` scans every text file in the repository (including itself, via reversed
literals) for forbidden affiliation tokens and confirms the author metadata, the repository URL,
the unchanged preregistration hash and the Phase 1 manifest state. It is part of the default
`pytest` run.

## Citation

See `CITATION.cff`. Please cite as: Jongjae Lee (Independent Researcher, ORCID
0009-0001-2693-1482), `open_agent_code_config_narrowgate` (Phase 1, v0.2.0), 2026/2027,
<https://github.com/leeyonsei78/open_agent_code_config_narrowgate>.
