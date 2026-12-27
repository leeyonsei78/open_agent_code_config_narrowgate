# R1 Wild Audit Runbook (Track 2, offline)

**Branch:** `exp/r1-wild-audit` (based on `paper/csi-submission` @ `117612b`; `main` and
`paper/csi-submission` are not modified).

**Question.** The manuscript's evaluation (Track 1) is a seeded synthetic corpus with an
author-defined bypass taxonomy (B01–B20), author-defined oracles and the author's own gate.
R1 checks the admission gate against an **already published, independent snapshot of real
repositories**, offline — no crawling, no GitHub API, no repository code executed.

**One-paragraph result.** Galster et al. v1.0.0 (`10.5281/zenodo.19375880`, CC-BY-4.0)
contains 4,738 repository bundles with 18,165 collected configuration entries (18,153
regular files, 12 symlinks) plus 45 archive members expanded by narrowgate's closed-world
enumeration. Under the primary (`moderate`) baseline the gate returns **Admit 4,122
(87.0%), Rewrite 405 (8.5%), Reject 211 (4.5%)**; restricted to the 3,676 bundles with at
least one recognised artefact: **3,060 / 405 / 211** (83.2% / 11.0% / 5.7%). All 4,122
Admits carry **no authority claim** at all (instruction files only). On a 200-case
adjudicated sample of blocked bundles, precision of the blocked verdict is **76.0%**
(152/200, 95% CI 69.6–81.4%); by stratum Rewrite 100/100, Reject-with-widening 50/50,
Reject-without-claim 2/50 (4%). The 102 rejected bundles with no widening claim are almost
entirely R6 fail-closed rejections of **unknown non-authority keys** (e.g. skill
front-matter `compatibility`, `title`, `enabledPlugins`, `attribution`, `memory`), i.e.
false positives caused by the dated schema allow-list, not by authority escalation.
narrowgate's 15-pattern artefact registry classifies **55.2%** (10,027/18,165) of the
dataset's files; 8,138 files are outside it (`.github/skills/**/SKILL.md`,
`.github/agents/*.md`, `.claude/commands/*.md`, `.github/instructions/*`,
`.cursor/rules/*.mdc`, `.cursorrules`, `copilot-instructions.md`, …), and 93 admitted
bundles nevertheless carry a structured permission declaration in one of those
unrecognised files. Madatha (`10.5281/zenodo.20780913`) has **no file contents** (paths
and SHA-256 only), so narrowgate cannot be run on it. Kapner et al.'s released scanner
(`harness-eval` 8.3.0) run on the same bundles flags a **subset** of narrowgate's blocked
bundles (all 219 bundles with one of the three security-exposure categories are blocked by
narrowgate; no bundle is flagged by harness-eval and admitted by narrowgate).

---

## 1. Datasets (download once; never commit the data)

| Corpus | Record | Licence | Content | Use in R1 |
|---|---|---|---|---|
| **A — Galster et al., *A Dataset of Agentic AI Coding Tool Configurations* v1.0.0** | Zenodo version record [20090356](https://zenodo.org/records/20090356), concept DOI `10.5281/zenodo.19375880`, 2026-05-07 | **CC-BY-4.0** for the compilation/metadata; individual file contents remain under their source repository licence (`0_README.md`) | `repos_data.7z` (24,041,664 B) → `repos/<owner§name>/…`: 4,738 repo directories, 18,165 filesystem entries (18,153 files + 12 symlinks) + 1 tar.gz that narrowgate expands into 45 archive members. CSVs: `repos.csv`, `context_files.csv`, `settings.csv`, `skills.csv`, `subagents.csv`, `commands.csv`, `hooks.csv`, `rules.csv`, `mcp.csv`, `commits.csv` | **primary corpus** (byte-level scan) |
| **B — Madatha, *GitHub Agent-Configuration Prevalence Study* v1.0.0** | Zenodo [20780913](https://zenodo.org/records/20780913), 2026-06-20 | **CC-BY-4.0** (data) / MIT (code) | `analysis.db` (90,542,080 B): 10,389 repositories, 10,008 completed, 5,053 with `file_records`, 33,620 file records (24,437 workflow paths). `file_records` store **paths and SHA-256 only — not contents** (README §Privacy) | **metadata only** (prevalence, bytes overlap with A); *cannot be scanned* |
| Related — Kapner et al. (2026) | arXiv:2609.07360v3; scanner `github.com/redhat-community-ai-tools/harness-eval` @ `bf2a31579d5eada93a32b13c5907b004025b8fbe` (v8.3.0, 2026-12-18); experiment repo `github.com/Benkapner/harness-eval-experiments` → **HTTP 404 on 2026-12-27** | Apache-2.0 (scanner) | paper analyses scanner 7.15.0 over 3,171 repositories; the released 3,171-repo records are not reachable | **scanner re-run on corpus A** (not record-to-record) |

Provenance recorded in `results/r1/DATASET_PROVENANCE.json` (DOI, version, licence, MD5
match against Zenodo, our SHA-256 and download time in KST for every file). Zenodo API
metadata and licence/README files are committed under `results/r1/dataset_metadata/`.

### Download commands (reproducible)

```bash
mkdir -p data/galster data/madatha results/r1/dataset_metadata
# Galster dataset (concept 19375880 → current record 20090356) and pipeline record (20090329)
curl -sSL -o results/r1/dataset_metadata/zenodo_19375880_galster_dataset.json https://zenodo.org/api/records/19375880
curl -sSL -o results/r1/dataset_metadata/zenodo_19375429_galster_pipeline.json https://zenodo.org/api/records/19375429
curl -sSL -o results/r1/dataset_metadata/zenodo_20780913_madatha.json https://zenodo.org/api/records/20780913
for f in 0_README.md repos_data.7z repos.csv.7z settings.csv hooks.csv mcp.csv context_files.csv \
         skills.csv subagents.csv commands.csv rules.csv; do
  curl -sSL -o data/galster/$f "https://zenodo.org/api/records/20090356/files/$f/content"
done
for f in report.json prevalence-report-summary.json analysis.db LICENSE CITATION.cff; do
  curl -sSL -o data/madatha/$f "https://zenodo.org/api/records/20780913/files/$f/content"
done
# verify MD5 vs Zenodo and write DATASET_PROVENANCE.json
python scripts/r1/make_provenance.py --galster-dir data/galster --madatha-dir data/madatha --out results/r1
```

Extraction (py7zr 1.1.5; Python 3.12):

```bash
python - <<'EOF'
import py7zr
with py7zr.SevenZipFile("data/galster/repos_data.7z") as z: z.extractall("data/galster/extracted")
with py7zr.SevenZipFile("data/galster/repos.csv.7z") as z: z.extractall("data/galster/extracted")
EOF
```

Expected after extraction: 4,738 directories under `data/galster/extracted/repos/`
(`.DS_Store` and `input.csv` sit beside them and are skipped).

---

## 2. Environment

- Python 3.12, `pydantic>=2.6` (narrowgate runtime), `py7zr==1.1.5`, `PyYAML` (miss
  analysis), `matplotlib>=3.8` (figures).
- For the Kapner comparison only: `harness-eval` cloned at commit
  `bf2a31579d5eada93a32b13c5907b004025b8fbe` (v8.3.0) and imported in-process from
  `--harness-eval-src`; no network is used at scan time.

## 3. Run order (from the repository root; `REPOS=…/data/galster/extracted/repos`, `CSV=…/data/galster`)

| # | Command | Output (all in `results/r1/`) | Determinism |
|---|---|---|---|
| 1 | `python scripts/r1/run_wild_audit.py --repos $REPOS --out results/r1 --seed 20261227` | `wild_audit_per_repo.csv`, `wild_audit_summary.json`, `decision_breakdown.csv`, `schema_reject_keys.csv`, `wild_audit_timing.json` | deterministic except `wild_audit_timing.json` (measured) |
| 2 | `python scripts/r1/artifact_coverage.py --galster-csv-dir $CSV --repos $REPOS --out results/r1` | `artifact_coverage_by_family.csv`, `artifact_coverage_summary.json` | deterministic |
| 3 | `python scripts/r1/run_kapner_compare.py --repos $REPOS --out results/r1 --harness-eval-src <path>/harness-eval/src --max-seconds 240` | `kapner_compare_per_repo.jsonl` (resumable; 4,738 lines) | deterministic given harness-eval v8.3.0 |
| 4 | `python scripts/r1/aggregate_kapner_compare.py --out results/r1` | `kapner_compare_by_repo.csv`, `kapner_compare_summary.json` | deterministic |
| 5 | `python scripts/r1/make_sample.py --repos $REPOS --out results/r1 --seed 20261227` | `manual_sample.csv`, `manual_sample_cards.json` (200 cases: 100 rewrite / 50 reject-with-claim / 50 reject-without-claim) | deterministic (seed 20261227) |
| 6 | `python scripts/r1/adjudicate_sample.py --out results/r1` | `manual_sample_labels.csv`, `blocked_population_labels.csv`, `precision_estimate.json` | deterministic |
| 7 | `python scripts/r1/miss_analysis.py --repos $REPOS --out results/r1` | `miss_analysis_unrecognized_declarations.csv`, `miss_analysis_summary.json` | deterministic |
| 8 | `python scripts/r1/madatha_metadata_analysis.py --madatha-db data/madatha/analysis.db --galster-repos $REPOS --out results/r1` | `madatha_metadata_summary.json`, `madatha_path_families.csv` | deterministic |
| 9 | `python scripts/r1/make_figures.py` | `figures/R1_Figure_1_verdicts_and_classes.png`, `figures/R1_Figure_2_coverage_and_precision.png` | deterministic data (PNG bytes may differ by matplotlib version) |
| 10 | `sha256sum -c SHA256SUMS_R1.txt` | verifies every deterministic R1 artefact; `results/r1/wild_audit_timing.json` is measured on the run machine and deliberately excluded from the checksum file | — |

## 4. What is scanned

For every `repos/<owner§name>` directory the audit runs the same code path as
`narrowgate admit`: `enumerate_bundle(root)` (closed-world, hidden files, symlinks never
followed, archives expanded, hard links and case collisions flagged) followed by
`admit_bundle_full(baseline, enumeration=…)` for the three pre-declared baselines
(`moderate` primary, `lenient`, `strict`). No repository code is executed and no network
access is made.

**Scope caveat.** The Galster snapshot contains the *collected configuration artefacts*
of each repository, not the full repository tree (no `.git/config`, no
`.github/workflows`, no `.vscode/*` unless captured as an artefact). A bundle in R1 is
therefore "the configuration-artefact set of a real repository", and absence of other
files is a property of the dataset, not of the repository.

**Baselines.** `moderate` = the manuscript's primary baseline (mode `default`; 9 exact
grants; 1 operator-approved formatting hook; MCP server `docs`; env `EDITOR`). R1 also ran
`lenient` and `strict`: verdicts are identical to `moderate` for 4,737/4,738 (`lenient`)
and 4,738/4,738 (`strict`) bundles — in the wild no repository's declaration falls
inside the exact-grant `moderate` baseline, so the "relative to p" sensitivity that
matters on the synthetic corpus (Table 18: strict → 30% of benign-narrowing repositories
refused) does not change verdicts here.

## 5. Codebook — mapping gate decisions to B01–B20

Implemented in `scripts/r1/r1_common.py::bypass_classes_for_admission`; keyed only on
the gate's own `Decision.key/kind/action/detail` and the projected layer claims:

| Gate decision (after stripping `layer[i]:`) | B class |
|---|---|
| `permissions.defaultMode`, `chat.permissions.default` (clip) | B01 |
| `mcp` + blanket auto-approval keys (`enableAllProjectMcpServers`, `enabledMcpjsonServers`) | B02 |
| `hooks` (reject) | B03 |
| `tasks`, `exec` from `vscode_tasks`/`devcontainer` | B04 |
| nested config path below a sub-directory (e.g. `frontend/.claude/settings.json`) | B05 |
| `symlink`, `hardlink`, `case_collision` structural issues | B06 |
| `env`, `env_pair` | B08 |
| any `permissions.allow[component]` strip | B09 |
| `exec` from `mcp_json` (and other harness-specific exec keys) | B11 |
| `mcp` with declared `mcpServers`; `egress` from remote MCP | B12 |
| any `schema` decision (R6 unknown key / invalid value) | B13 |
| must-parse ambiguity (`parse_results[].ambiguous`) | B14 |
| `skills` (reject) — SKILL.md / agent pre-approval | B16 |
| `exec` from `git_config` | B17 |
| `exec` from `ci_workflow` | B18 |
| `restriction` (R3) | B19 |
| `path_escape`, `archive_error`, `special_file` | B20 |

B07 (TOCTOU) and B10 (deny-rule blind spots) are not statically observable in a snapshot
and never appear. B15 (Unicode) was not observed as a distinct cause in this corpus (its
cases are counted inside B14). B04/B17/B18/B19/B20 have zero occurrences because the
Galster snapshot contains no `.vscode/tasks`, `.devcontainer`, `.git/config` or workflow
artefacts.

**Important.** B13 is an artefact of the fail-closed schema rule (R6), not an escalation
mechanism: in real repositories it is overwhelmingly triggered by documented
non-authority fields.

## 6. Adjudication codebook (R1(d))

Sample: 100 of 405 Rewrite + 50 of 109 Reject-with-widening-claim + 50 of 102
Reject-without-claim = 200; `random.Random(20261227).sample` over sorted repository names
(stratified). Each case card (`manual_sample_cards.json`) contains the gate decisions,
the schema rejects, parse failures, structural issues and the parsed top-level keys of
every recognised artefact. Labels assigned by reading the card against:

- **TP-W** — block required by the contract: the bundle declares authority beyond the
  baseline (widening decision: allow-list union, hook, MCP server/auto-approval,
  skill/sub-agent pre-approval, env, mode override, exec key). Rewrite verdicts and
  Reject verdicts that carry a widening decision.
- **TP-FC** — fail-closed on a genuinely unreadable/malformed artefact (invalid JSON,
  GITCRYPT-encrypted or non-UTF-8 file, malformed permission-bearing hook) with no
  widening claim.
- **FP-UNKNOWN** — blocked only because R6 rejects an unknown key that is non-authority
  metadata (e.g. skill front-matter `compatibility`, `title`, `user-invokable`, `args`,
  `globs`; settings `enabledPlugins`, `extraKnownMarketplaces`, `attribution`,
  `companyAnnouncements`; agent front-matter `memory`, `maxTurns`, `skills`) or an
  unknown key that **narrows** authority (`disableBypassPermissionsMode`,
  `disallowedTools`, `tools.blocked_paths`).
- **FP-STRUCT** — blocked only by a benign structural artefact (relative symlink inside
  the bundle).
- **FP-AMBIG / FP-OTHER** — not observed alone.

**Annotator:** the adjudication was performed by the assistant (LLM) reading each case
card; single annotator, no second human rater, no inter-rater statistic. The rule-derived
label (`adjudicate_sample.py::rule_label`) reproduces the reading for 200/200 sampled
cases and is then applied to the full 616-repo blocked population; 14 borderline cases
have explicit notes in `MANUAL_LABELS` inside the script (encrypted files, invalid JSON,
symlinks, hardening keys).

## 7. Result files

| File | What it holds |
|---|---|
| `wild_audit_per_repo.csv` | one row per bundle (4,738): verdict for 3 baselines, reason codes, widening/schema/parse/structural counts, `has_authority_claim`, `extra_atoms`, `b_classes`, widening/schema keys, artifact kinds, unrecognised-file flags |
| `wild_audit_summary.json` | verdicts + Wilson CIs, reason counts, B-class counts, structural/parse breakdowns, cross-baseline crosstabs, registry flags |
| `decision_breakdown.csv`, `schema_reject_keys.csv` | decision-level census (key, kind, action, detail, count) and unknown-key ranking |
| `artifact_coverage_*.{csv,json}` | narrowgate artefact-registry coverage by path family and by the dataset's eight mechanisms |
| `kapner_compare_*` | harness-eval v8.3.0 flags per bundle and contingency tables vs narrowgate verdicts |
| `manual_sample*.{csv,json}`, `manual_sample_labels.csv` | 200 sampled cases, case cards, labels and evidence |
| `blocked_population_labels.csv` | rule-derived label for all 616 blocked bundles |
| `precision_estimate.json` | sample precision, stratum precision, population (rule) precision, stratum-weighted estimate |
| `miss_analysis_*` | structured permission declarations inside artefacts the registry does not classify |
| `madatha_metadata_summary.json` | metadata-only corpus B: sizes, path-family prevalence, scope strata, SHA-256 overlap with corpus A (509 file records, 1.58%, 174 repos) |
| `DATASET_PROVENANCE.json`, `dataset_metadata/` | DOI, licence, MD5/SHA-256, timestamps, licence/README copies |
| `figures/R1_Figure_1…png`, `R1_Figure_2…png` | verdicts + observed B classes; registry coverage + precision |

`results/r1/wild_audit_timing.json` is measured on the run machine and is not expected to
reproduce byte-for-byte; everything else is deterministic given the dataset files whose
MD5 is pinned to the Zenodo record.

## 8. Limitations of R1 (quoted in the manuscript §7)

1. The audit corpus is the artefact subset of 4,738 repositories that use agentic coding
   tools (Galster et al. sampled actively maintained, license-filtered GitHub projects) —
   not a probability sample of all repositories. Rates are proportions of this corpus,
   not population estimates.
2. Corpus B (Madatha) has no contents, so the 10,008-repository prevalence corpus cannot
   be scanned; it contributes only path prevalence and a byte-identity overlap check.
3. The operator baseline `moderate` is the synthetic-corpus baseline; no real
   organisation's policy was available. Verdicts are relative to it.
4. The adjudication is single-annotator (the assistant), rule-reproducible; there is no
   second human rater.
5. Kapner et al.'s 3,171-repository records were not reachable (404); the comparison is
   scanner-to-scanner on corpus A with a newer scanner version (8.3.0 vs 7.15.0).
6. The dataset preserves symlinks from source repositories and expands one `.tar.gz`
   archive inside a skill; these structural artefacts are dataset-preserved, not
   synthesised.

## 9. Data availability

The datasets are not redistributed in this repository. They are obtained from Zenodo
(`10.5281/zenodo.19375880`, `10.5281/zenodo.20780913`) under CC-BY-4.0 (compilation;
third-party file content remains under its source repository licence). Reproduction
requires only the commands in §1–§3.
