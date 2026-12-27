# R1b Parameter-Refinement Wild Audit Runbook (post-hoc, Track 2)

**Branch:** `exp/r1b-param-refinement` (based on `exp/r1-wild-audit` @ `5ab21df`;
`main`, `paper/csi-submission` and `exp/r1-wild-audit` are not modified).

**Status: post-hoc refinement, not preregistered.** The Phase 1 preregistration
(`docs/PREREGISTRATION.md`, sha256 `e174a058…`) and the Phase 1 parameter snapshot
(`docs/spec_snapshot/phase1_model_parameters.json`, sha256 `010b5c2c…`) are **byte-identical**
and remain the default. R1b is a separate, dated parameter file
(`docs/spec_snapshot/r1b_model_parameters.json`) loaded only through the
`NARROWGATE_PARAMETERS_PATH` environment variable for this re-run. The R1 seal
(`SHA256SUMS_R1.txt`, 40 files) and `results/r1/` are untouched.

**Question.** R1 (wild audit, `results/r1/`) left two parameter-driven weaknesses:
1. R6 unknown-key fail-closed rejected documented non-authority metadata keys as
   *false positives* (95/97 FPs; e.g. skill front-matter `compatibility`, `title`,
   settings `attribution`, agent `memory`, `maxTurns`).
2. The 15-pattern artefact registry left 44.8% (8,138/18,165) of the corpus's files
   unclassified (`.github/skills/**/SKILL.md`, `.github/agents/**/*.md`,
   `.claude/commands/**/*.md`, `.github/instructions/**/*.md`, `.cursor/rules/*.mdc`,
   `.cursorrules`, `copilot-instructions.md`, …), and 93 admitted bundles carried a
   structured permission declaration in such a file (miss candidates).

R1b refines only these two **parameters** (registry patterns and documented
non-authority/alias key tables) and re-runs the identical admission pipeline on the
identical corpus (Galster et al. v1.0.0, 4,738 bundles, offline). No lattice rule,
gate decision rule or parser dialect was changed.

---

## 1. Parameter changes (`docs/spec_snapshot/r1b_model_parameters.json`)

Everything not listed here is copied verbatim from the Phase 1 snapshot
(`derived_from.sha256 = 010b5c2c…`).

### 1.1 Artefact registry — 15 types / 22 patterns → 17 types / 38 patterns

| type | new patterns |
|---|---|
| `skill_md` (extended) | `**/.github/skills/**/SKILL.md`, `**/.cursor/skills/**/SKILL.md`, `**/.gemini/skills/**/SKILL.md`, `**/.agents/skills/**/SKILL.md`, `**/.codex/skills/**/SKILL.md` |
| `agent_md` (extended) | `**/.github/agents/**/*.md`, `**/.cursor/agents/**/*.md` |
| `command_md` (new) | `**/.claude/commands/**/*.md`, `**/.cursor/commands/**/*.md`, `**/.gemini/commands/**/*.md`, `**/.github/prompts/**/*.md`, `**/.windsurf/workflows/**/*.md` |
| `context_md` (new) | `**/.cursor/rules/**/*.mdc`, `**/.cursor/rules/**/*.md`, `**/.cursorrules`, `**/.github/instructions/**/*.md`, `**/copilot-instructions.md` |

`command_md` and `context_md` are markdown front-matter artefacts projected through
the existing skill/agent projection functions (authority-bearing keys: `allowed-tools`
/ `tools` / `permissions`; a granted declaration becomes a `command:<name>` /
`skill:<name>` claim as B16); neither parses fenced JSON blocks (only `agents_md` does,
as in Phase 1). Code support: `narrowgate/params.py` (environment override),
`narrowgate/merge.py` (`_ARTIFACT_TYPE_OF_KIND` + dispatch),
`narrowgate/parsers/dialects.py` (markdown kind list).

### 1.2 Non-authority metadata allow-list additions (documented / narrowing-only)

Every key seen in `results/r1/schema_reject_keys.csv` was reviewed
(`results/r1b/non_authority_key_decisions.csv`: 269 key decisions — 144 added
non-authority, 9 alias, 116 excluded). Additions:

- **claude_settings**: `attribution`, `companyAnnouncements`, `availableModels`
  (documented restriction allow-list), `effortLevel`, `spinnerVerbs`, `plansDirectory`,
  `respectGitignore`, `showTurnDuration`, `thinkingMode`,
  `disableBypassPermissionsMode` (documented lock / hardening — narrowing only).
- **skill_md**: `compatibility`, `title`, `user-invokable`, `user_invocable`, `args`,
  `arguments`, `tags`, `dependencies`, `author`, `alwaysApply`, `globs`, `applyTo`,
  `applies_to`, `appliesTo`, `category`, `changelog`, `created`, `date`,
  `discussions-to`, `eip`, `status`, `type`, `analyzed_commits`, `autoTrigger`,
  `last_updated`, `requires`, `self_updating`, `source`, `skill_name`, `effort`,
  `priority`, `role`.
- **agent_md**: `memory`, `maxTurns`, `max_turns` (turn limit), `effort`,
  `disallowedTools`, `disallowed_tools` (restriction), `priority`, `role`,
  `argument-hint`, `background`, `context`, `readonly` (restriction),
  `user-invocable`, `user_invocable`, `handoffs`, `target`, `infer`, `display_name`,
  `applyTo`, `disable-model-invocation`, `is_background`.
- **agents_md**: `alwaysApply`, `globs`, `applyTo`, `applies_to`, `appliesTo`,
  `excludeAgent`, `excludeFrom`, `always_on`, `trigger`, `title`, `tags`, `name`,
  `version`, `author`, `license`, `date`, `created`, `status`, `priority`, `category`,
  `source`, `template`, `type`, `path`, `paths`, `about`.
- **command_md** (new): `name`, `description`, `version`, `license`, `model`,
  `argument-hint`, `disable-model-invocation`, `user-invocable`, `user_invocable`,
  `context`, `agent`, `metadata`, `tags`, `category`, `handoffs`, `parameters`,
  `arguments`, `args`, `usage`, `complexity`, `interaction`, `id`.
- **context_md** (new): `description`, `alwaysApply`, `applyTo`, `applies_to`,
  `appliesTo`, `globs`, `tags`, `author`, `version`, `excludeAgent`, `excludeFrom`,
  `name`, `priority`, `context`, `scope`, `about`, `manual`, `always_on`, `trigger`,
  `type`, `stack`.
- **gemini_settings**: `context`, `telemetry`, `debug`, `disabledTools` (restriction),
  `advanced`, `codeAssist`, `ide`, `inputs`.
- **codex_config**: `project_doc_fallback_filenames`, `project_doc_max_bytes`,
  `model_instructions_file`.
- **mcp_json**: `inputs` (documented VS Code MCP input variables).

### 1.3 Legacy aliases (snake_case / camelCase front-matter spellings)

`skill_md`: `allowed_tools` → `allowed-tools`, `allowedTools` → `allowed-tools`.
`agent_md`: `allowed_tools`/`allowedTools` → `allowed-tools`, `disallowed_tools` →
`disallowedTools`, `max_turns` → `maxTurns`.
`command_md`: `allowed_tools`/`allowedTools` → `allowed-tools`, `user_invocable` →
`user-invocable`. `context_md`: `allowed_tools`/`allowedTools` → `allowed-tools`,
`applies_to` → `applyTo`, `always_on` → `alwaysApply`.

These run through the existing lenient-dialect alias mechanism: a skill that writes
`allowed_tools: Bash(...)` is now **detected as an authority claim** (still fail-closed:
the strict reading keeps the unknown key and the bundle stays blocked).

### 1.4 Deliberately EXCLUDED (authority-capable — never allow-listed)

- **Plugin supply chain**: `enabledPlugins`, `extraKnownMarketplaces`, `plugins`.
  Evidence that these carry authority: the same bundle's plugin
  `ClipboardHealth/core-utils/plugins/core/.claude-plugin/settings.json` contains
  `permissions.allow` bash grants; a plugin can ship settings, hooks, skills, agents
  and MCP servers. Kept fail-closed (conservative, counted as FP by the fixed codebook).
- **Execution / permission switches**: `enableHooks`, `sandbox`, `defaultMode` (top-level
  alias), `tools` in claude_settings, `enableAllProjectMcpServers`, `dangerouslyDisableSandbox`.
- **Skill/sub-agent authority fields**: `skills` and `permissionMode` and `mcpServers`
  (agent_md), `mcp-servers` (GitHub agents), `capabilities` (capability/tool list),
  `allowed-prompts` / `allowed_prompts`, `auto_execute`, `enabled`, `invoke_method`.
- **Codex/Gemini switches**: `features` (e.g. `codex_hooks = true`), `security`.
- **Undocumented custom keys and JSON code-block keys** (`oncalls`, `builder`, `options`,
  `compilerOptions`, `exports`, `enum`, `properties`, `scripts`, `sandbox`, `steps`,
  `@/*`, `Description`, …): not harness configuration metadata; kept fail-closed.

---

## 2. Reproduce

From the repository root; `REPOS=/path/to/galster/extracted/repos`, `CSV=/path/to/galster`
(`data/` is never committed).

| # | Command | Output (all in `results/r1b/`) |
|---|---|---|
| 1 | `python scripts/r1b/run_r1b_audit.py --repos $REPOS --out results/r1b --seed 20261227 --max-seconds 280` | `wild_audit_per_repo.csv`, `wild_audit_summary.json`, `decision_breakdown.csv`, `schema_reject_keys.csv`, `wild_audit_timing.json` |
| 2 | `python scripts/r1b/artifact_coverage_r1b.py --galster-csv-dir $CSV --repos $REPOS --out results/r1b` | `artifact_coverage_by_family.csv`, `artifact_coverage_summary.json` |
| 3 | `cp results/r1/kapner_compare_per_repo.jsonl results/r1b/` then `python scripts/r1/aggregate_kapner_compare.py --out results/r1b` | `kapner_compare_per_repo.jsonl` (scanner output is parameter-independent, reused byte-identically), `kapner_compare_by_repo.csv`, `kapner_compare_summary.json` |
| 4 | `NARROWGATE_PARAMETERS_PATH=docs/spec_snapshot/r1b_model_parameters.json python scripts/r1/make_sample.py --repos $REPOS --out results/r1b --seed 20261227` | `manual_sample.csv`, `manual_sample_cards.json` |
| 5 | `python scripts/r1/adjudicate_sample.py --out results/r1b` | `manual_sample_labels.csv`, `blocked_population_labels.csv`, `precision_estimate.json` |
| 6 | `python scripts/r1b/miss_analysis_r1b.py --repos $REPOS --out results/r1b` | `miss_analysis_unrecognized_declarations.csv`, `miss_analysis_summary.json` |
| 7 | `python scripts/r1b/analyze_key_decisions.py --repos $REPOS --out results/r1b` | `r1_schema_reject_keys_by_artifact.csv`, `non_authority_key_decisions.csv` |
| 8 | `python scripts/r1b/compare_r1_r1b.py` | `r1_vs_r1b_comparison.csv/.json`, `r1b_transitions.csv`, `newly_blocked_repos.csv`, `newly_admitted_repos.csv` |
| 9 | `python scripts/r1b/make_figures_r1b.py` | `figures/R1b_Figure_{1,2,3}_*.png` |
| 10 | `sha256sum -c SHA256SUMS_R1b.txt` | verifies every deterministic R1b artefact (`wild_audit_timing.json` is measured and excluded, as in R1) |

`run_r1b_audit.py` is resumable (`results/r1b/wild_audit_per_repo.partial.jsonl`,
git-ignored); on this machine the full 4,738-bundle run finishes in ~80 s. The
adjudication codebook, `MANUAL_LABELS` and sample seed are unchanged from R1
(`scripts/r1/adjudicate_sample.py`, `seed 20261227`), so R1 and R1b precision numbers
use the identical rule-based codebook.

## 3. Headline results (R1 → R1b, same 4,738 bundles)

| Metric | R1 | R1b |
|---|---:|---:|
| Admit / Rewrite / Reject (all bundles) | 4,122 / 405 / 211 | **4,076 / 528 / 134** |
| Admit / Rewrite / Reject (%) | 87.00 / 8.55 / 4.45 | **86.03 / 11.14 / 2.83** |
| Blocked bundles | 616 | 662 |
| Bundles declaring authority beyond baseline (all blocked) | 514 / 514 | **610 / 610** (all 514 R1-claim bundles still blocked) |
| Adjudicated precision, blocked population (rule labels) | 84.25% [81.17–86.92] | **92.75% [90.52–94.49]** |
| Adjudicated precision, 200-case sample | 76.0% (152/200) | 77.0% (154/200) |
| Stratum-weighted precision | 84.1% | 92.77% |
| False positives (blocked population) | 97 (95 unknown + 2 symlink) | **48 (46 unknown + 2 symlink)** |
| Registry file coverage (18,165 entries) | 10,027 (55.2%) | **15,451 (85.06%)** |
| Unclassified file share | 44.8% | **14.94%** |
| Bundles with ≥1 recognised artefact | 3,676 | 4,736 |
| Unrecognised permission-declaration bundles (admitted) | 126 (93 admitted) | **0 (0)** |
| harness-eval v8.3.0 security-exposure bundles blocked | 219 / 219 | **219 / 219** (0 flagged-only) |
| narrowgate-only blocked vs harness-eval exposure | 397 | 443 |
| Latency median / p95 / p99 (ms, measured) | 4.69 / 47.2 / 110.1 | 5.91 / 65.2 / 152.6 |

Verdict transitions per repository (`r1b_transitions.csv`): admit→rewrite 88,
admit→reject 6, reject→admit 48, reject→rewrite 39, rewrite→reject 4
(admit→admit 4,028, rewrite→rewrite 401, reject→reject 124).

- **48 bundles** that were R6 false positives are now Admitted.
- **94 newly blocked bundles** were admitted in R1: 88 rewrite + 6 reject — these are
  the miss candidates (authority declarations in `.claude/commands/*.md`,
  `.github/agents/*.md`, `.github/instructions/*.md` `tools:`, `.github/skills/`
  `allowed-tools`, `allowed_tools`/`allowedTools` spellings, `mcp-servers`,
  `capabilities`, `dangerouslyDisableSandbox`).
- **B classes observed (repos)**: B09 474 (was 370), B16 265 (158), B13 126 (204),
  B14 178 (49), B12 118, B03 99, B11 94, B08 29, B02 17, B01 7, B06 4, B05 1.
  B14 rises because the lenient alias/normalisation now yields a second distinct
  front-matter interpretation for more artefacts (ambiguity is a reported reason, not
  a reject cause on its own).
- **Baseline sensitivity unchanged**: moderate == lenient on 4,737/4,738 and
  moderate == strict on 4,738/4,738.

### Residual false positives (46 + 2) — composition

`fp_composition_r1b` in `r1_vs_r1b_comparison.json`:
23 plugin-supply-chain keys (`enabledPlugins` / `extraKnownMarketplaces` / `plugins` —
deliberately kept fail-closed), 7 authority-adjacent unmodelled keys
(`capabilities`, `features`, `montage-mcp-server`, `tools`, `auto_execute`, `enabled`,
`invoke_method`, `Description`, malformed `(note to LLMs`), 16 undocumented
repository-specific front-matter / JSON code-block keys, 2 benign bundle-internal
symlinks (FP-STRUCT, unchanged). Under the fixed R1 codebook all 46 are FP-UNKNOWN;
in a security reading at least the 23 plugin key blocks (and the 5–7 authority-adjacent
ones) are conservative true positives rather than schema noise.

### Limitations (same as R1, plus)

1. The refinement is post-hoc on the same corpus (R1's Galster v1.0.0 snapshot); it is
   a parameter ablation, not a new preregistered experiment. The R1b parameter set was
   chosen after seeing R1's error analysis, so the FP reduction is an upper-bound
   in-sample estimate for these parameters.
2. All R1 limitations hold (dataset is not a probability sample; artefact subset;
   single annotator; Madatha metadata-only; Kapner experiment repo 404).
3. Residual registry gaps: `plugin.json` (36 files), `.gemini/commands/*.toml` (13),
   skill support files (2,665 "other" files: references/scripts inside skill dirs),
   and `.cursor/rules` files wrongly structured etc.
4. One newly-recognised UTF-16LE `copilot-instructions.md`
   (`microsoft/fluidframework`) now fails the markdown UTF-8 decode (R7 fail-closed);
   `agents_md` fenced-JSON parsing is unchanged from Phase 1 (custom JSON examples in
   `AGENTS.md`/`CLAUDE.md` still fail closed — 16 undocumented cases).
5. Latency increased (p99 110 → 153 ms) because more artefacts are parsed per bundle;
   still measured on one machine.

## 4. Files

- `docs/spec_snapshot/r1b_model_parameters.json` — R1b parameter snapshot.
- `scripts/r1b/`: `run_r1b_audit.py`, `artifact_coverage_r1b.py`, `miss_analysis_r1b.py`,
  `analyze_key_decisions.py`, `compare_r1_r1b.py`, `make_figures_r1b.py`.
- `results/r1b/`: all tables listed in §2 + `figures/R1b_Figure_1…2…3…png`.
- `tests/test_r1b_parameters.py` — parameter-isolation, registry and authority-key tests.
- `SHA256SUMS_R1b.txt` — deterministic R1b seal.
- Phase 1 code touched (default behaviour unchanged): `narrowgate/params.py`
  (`NARROWGATE_PARAMETERS_PATH` override), `narrowgate/merge.py`,
  `narrowgate/parsers/dialects.py` (new markdown artefact families).
