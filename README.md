# open_agent_code_config_narrowgate

**A Narrowing-Only Conformance Contract for AI Coding-Agent Configuration: Formal Semantics,
Import-Boundary Gate, and Adaptive Bypass Evaluation**

- **Stage:** Phase 0 scaffold (v0.1.0) — design frozen **2026-12-26 (KST)**; main experiments are
  **Phase 1** and have **not** been run yet.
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
`.mcp.json`, hooks, skills, tasks, `.git/config`, …) can widen the authority of an AI coding
agent before the developer consents (CVE-2025-53773, CVE-2026-33068; OWASP AI Agent Security
Cheat Sheet, 2026-12-09 commit `ef4e12b9`). OWASP now states the principle — repository
configuration “may narrow tool permissions, but must not widen them, change the permission mode,
or take effect before the user trusts the workspace” — as prose. This project turns that
sentence into a **conformance contract**: an authority lattice, narrowing-only merge semantics
(Theorems 1–5), sound must-parse semantics, a content-bound import gate, and (Phase 1) an
adaptive bypass benchmark.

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

## Phase 0 exit criteria (design blueprint §6.3)

| Exit criterion | Status | Evidence |
|---|---|---|
| Repository scaffold on `main` | done | this repository |
| `docs/THREAT_MODEL.md` | done | assets, actors, trust boundaries, Layer 1/Layer 2 diagrams, anchors |
| `docs/FORMAL_MODEL.md` v0.1 | done | lattice `A`, combine operators, Theorems 1–5 (proof sketches), mapping table |
| `docs/spec_snapshot/` (2026-12-26) | done | 7 files with version metadata and status labels |
| `narrowgate/lattice.py`, `parsers/must.py`, `merge.py` minimal | done | see layout below |
| `tests/test_lattice_props.py` + parser/merge/gate/TOCTOU tests | done | `pytest` |
| `pytest` passes | **done** | 66 passed, 0 failed (64.17 s) |
| Hypothesis 10,000 draws → invariant 100 % | **done** | `eff(p,w) ⊑ p`: 10,000 / 10,000 draws (100 %) |
| `docs/PREREGISTRATION.md` v0.1 frozen + SHA-256 recorded | done | `docs/PREREGISTRATION.sha256`, `repro_manifest.json` |
| Spec ↔ implementation mapping (1 page) | done | `docs/FORMAL_MODEL.md` § 10 |

---

## Reproduce Phase 0

Requires Python ≥ 3.12. Minimal dependencies: `pydantic` (runtime), `pytest` + `hypothesis` (dev).
No GPU, no LLM, no network.

```bash
# optional editable install (the console entry point is a Phase 0 stub)
pip install -e ".[dev]"

# full test suite (includes the 10,000-draw Hypothesis property test, ~1 min)
python -m pytest -q

# run the checks and write results/phase0/phase0_checks.json
python scripts/run_phase0_checks.py

# record the Hypothesis draw statistics (what run_phase0_checks.py does for you)
NARROWGATE_PHASE0_REPORT=results/phase0/invariant_stats.json python -m pytest -q tests/test_lattice_props.py
```

### Results recorded on 2026-12-26 (KST)

| Check | Result |
|---|---|
| `pytest` | 66 passed, 0 failed (64.17 s) |
| Hypothesis property `tests/test_lattice_props.py::test_eff_below_baseline_10000` | **10,000 draws, 10,000 invariant holds, 100 %** (`max_examples=10000`, `deadline=None`, `database=None`, `derandomize=True`) |
| Small-model enumeration (`tests/test_small_model.py`) | exhaustive family: 768 cases, 100 % invariant, non-vacuous (unguarded semantics widens) |
| `sha256(docs/PREREGISTRATION.md)` | `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799` |
| `sha256(docs/PREREGISTRATION.sha256)` / full map | `repro_manifest.json`, `results/phase0/phase0_checks.json` |
| Forbidden affiliation tokens (university / company names) | **0 occurrences** across all repository text files (`tests/test_guard.py`) |
| Author metadata | `Jongjae Lee`, `Independent Researcher`, ORCID `0009-0001-2693-1482` in README, CITATION.cff, PREREGISTRATION, FORMAL_MODEL, THREAT_MODEL, repro_manifest |

---

## Repository layout (blueprint §6.2)

```
open_agent_code_config_narrowgate/
├─ README.md · LICENSE (Apache-2.0) · LICENSE-DATA (CC-BY-4.0) · CITATION.cff
├─ pyproject.toml · repro_manifest.json
├─ docs/
│  ├─ PREREGISTRATION.md · PREREGISTRATION.sha256
│  ├─ THREAT_MODEL.md · FORMAL_MODEL.md · DEVIATIONS.md
│  └─ spec_snapshot/           # 2026-12-26 version metadata & quotes (provenance kept)
├─ narrowgate/
│  ├─ lattice.py               # Authority lattice, ⊑, ⊓, ⊔, canonical JSON (JCS subset)   [implemented]
│  ├─ merge.py                 # key-kind combine operators + eff(p, w)                     [minimal]
│  ├─ parsers/must.py          # must-semantics parser (dup keys, BOM, JSONC, NFC)         [minimal]
│  ├─ gate/admission.py        # Admit / Rewrite / Reject (Def. 4.3)                        [provisional]
│  ├─ gate/runtime.py          # read_verified: O_NOFOLLOW + FD hash (Thm 4)                [minimal]
│  ├─ gate/rules.py            # R1–R9 registry with Phase 0 status
│  ├─ attest/manifest.py       # bundle digest, AdmissionRecord, HMAC signing              [minimal]
│  ├─ attest/verify.py         # record + bundle re-verification
│  ├─ artifacts.py             # closed-world enumeration (R9)                              [stub]
│  └─ cli.py                   # `narrowgate admit|scan|verify|explain`                     [stub]
├─ bench/                      # Track 1 generator, mutators B01–B20, 2 oracles, baselines, runner [stubs — Phase 1]
├─ tests/                      # lattice props, must parser, merge, import gate, TOCTOU, small model, guards
├─ scripts/run_phase0_checks.py
└─ results/phase0/phase0_checks.json
```

### Minimal formal core implemented in Phase 0

- **Authority lattice `A = M × 2^C × 2^P_w × 2^P_r × E × X × H × S × V × K`** with `⊑`, `⊓`, `⊔`,
  `⊥`, `⊤` and RFC 8785-JCS-subset canonical serialisation (no floats in Phase 0).
- **Combine operators (key kinds):** override, union, union-deny, lock, restriction allowlist,
  env pair, exception — each with `trust="repo"` (the gate: deflationary) and `trust="unguarded"`
  (baseline B0 behavioural model: may widen).
- **`eff(p, w) ⊑ p`** holds by construction for the gate and is property-tested on 10,000 draws.
- **Must semantics:** JSON/JSONC × duplicate-key last/first-wins × UTF-8 / UTF-8-BOM / UTF-16-BOM
  × NFC; ambiguity flagged; canonical re-serialisation provided; unparseable/focused-float → fail closed.
- **Admission gate (provisional):** `Admit ⇔ A_must(p, configs(B)) ⊑ p`; `Rewrite` gives the stripped
  authority; `Reject` for unparseable, schema-invalid or (without rewrite) widening artefacts.
- **Content-bound re-verification:** `read_verified` (O_NOFOLLOW, regular file, hash of the opened
  FD) and signed `AdmissionRecord` binding bundle digest + authority cap + policy digest.

---

## Document index

- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — assets, actors, trust boundaries, Layer 1 / Layer 2 diagrams, CVE anchors, B01–B20.
- [`docs/FORMAL_MODEL.md`](docs/FORMAL_MODEL.md) — lattice, key kinds, Definitions 4.1–4.3, Theorems 1–5 with proof sketches, metric mapping, implementation-status table.
- [`docs/PREREGISTRATION.md`](docs/PREREGISTRATION.md) — H1–H5, thresholds, metrics, 32 evaluation seeds (2000–2031), baselines B0–B4 (+ablations), corpus design (300 repos).
- [`docs/DEVIATIONS.md`](docs/DEVIATIONS.md) — deviations log (no deviations at the Phase 0 freeze).
- [`docs/spec_snapshot/README.md`](docs/spec_snapshot/README.md) — dated source snapshot index.
- [`repro_manifest.json`](repro_manifest.json) — SHA-256 seal of the frozen artefacts and Phase 0 checks.

---

## Guard checks

`tests/test_guard.py` scans every text file in the repository (including itself, via reversed
literals) for forbidden affiliation tokens and confirms the author metadata, the repository URL
and the preregistration hash. It is part of the default `pytest` run.

## What is *not* in Phase 0 (Phase 1)

- Track 1 synthetic corpus (300 repositories), baselines B0–B4 and ablations, the two independent
  oracles, the adaptive mutation closure, latency/friction measurement, result CSVs and figures.
- Full gate rule set R1–R9 beyond the Phase 0 subset; JSON5 / TOML / YAML / git-config parsers;
  closed-world bundle enumeration (`narrowgate.artifacts`); runtime wrapper and CLI sub-commands.
- Track 2 (excluded from the main contribution; no crawling code).

## Citation

See `CITATION.cff`. Please cite as: Jongjae Lee (Independent Researcher, ORCID
0009-0001-2693-1482), `open_agent_code_config_narrowgate` (Phase 0 scaffold), 2026,
<https://github.com/leeyonsei78/open_agent_code_config_narrowgate>.
