# Rel(AI)Build — GitHub Agent-Configuration Prevalence Study: Dataset, Scripts & Paper

Companion artifact for the preprint **"A Deterministic Control Plane for LLM Coding Agents"**
(Padmaraj Madatha, Happiest Minds Technologies — AIP Centre of Excellence, 2026).

This Zenodo record contains the dataset, analysis pipeline, figures, and a PDF of the
article needed to reproduce the empirical prevalence study (§7) and the figures of the paper.

> **Author artifact, not peer-reviewed.** The DOI for this record should be cited as
> reference `[artifact]` in the paper once assigned.

## Contents

| Path | Description |
| --- | --- |
| `paper/relaibuild-arxiv.pdf` | The article (PDF), reflecting the reviewed manuscript. |
| `dataset/report.json` | Full corpus analysis output — every aggregate, CI, and per-category statistic used in §7. Primary data source for all figures. |
| `dataset/organizations.txt` | The 9,357 distinct organisations represented in the corpus (one per line). |
| `dataset/analysis.db` | SQLite store (≈86 MB): `repositories`, `file_records`, `clone_pairs`, `credential_findings`, `permission_scopes`, `analysis_runs`. Queryable raw records. |
| `dataset/prevalence-report-summary.json` | Headline metrics extracted from `report.json`. |
| `dataset/report.md` | Human-readable Markdown rendering of the report. |
| `git-scrapper-source.tar.gz` | Full analysis pipeline source (TypeScript) + `prisma/schema.prisma` + plotting scripts. Excludes `node_modules`, `.git`, `.venv`, and secrets. |
| `figures/fig01–fig09 (.pdf)` | The nine paper figures as vector PDFs (encounter order). |
| `figures/fig10*.{png,svg}`, `fig11*.svg` | Earlier raster/SVG renders of the two data figures. |
| `implementation-study/*.html`, `ac-trace-table.csv` | §6/Appendix D illustrative build walkthrough reports (N=1). |
| `REPRODUCTION.md` | Step-by-step reproduction of the corpus, report, and figures. |
| `LICENSE` | MIT for code; data released CC-BY-4.0 (see file). |
| `CITATION.cff` | Citation metadata. |

## Privacy

The corpus is built from **public** GitHub repositories. The credential scanner records only
a `secretType` label and a line number — **never** the secret value — and `file_records` store
file paths and hashes, **not** file contents. The dataset has been scanned and contains no live
credentials.

## Headline findings (see `dataset/report.json` → `paperStudy`)

- **Exact-duplicate propagation (robust headline):** 10.1% fork-adjusted / 18.75% raw of tracked
  config paths are SHA-256 exact duplicates across independent repositories; 75.5% of clone pairs
  cross organisational boundaries.
- **Version-control immaturity (indicative):** 58% single-commit; 0.4 vs 0.6 commits/month after
  age-normalisation against CI/CD workflows in the same repos.
- **Permission declarations (indicative):** <1% of agent configs (parser-fragile, n=31) vs 33% of
  GitHub Actions workflows.

See `REPRODUCTION.md` to regenerate everything from source.
