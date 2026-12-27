# Reproduction Guide

Reproduces the prevalence study (§7) and the paper figures from source.

## A. Inspect the published dataset (no rebuild)

```bash
# headline metrics
python3 -c "import json; d=json.load(open('dataset/report.json')); import pprint; pprint.pp(d['paperStudy']['prevalenceTable'][:5])"
# query the SQLite store
sqlite3 dataset/analysis.db ".tables"
sqlite3 dataset/analysis.db "SELECT secretType, COUNT(*) FROM credential_findings GROUP BY secretType;"
```

## B. Regenerate the figures from the dataset

Requires Python 3 with `matplotlib`.

```bash
tar -xzf git-scrapper-source.tar.gz           # or use your own checkout
# Figures 8 & 9 (data plots) -> PDF
python3 git-scrapper/scripts/plot-figures-pdf.py dataset/report.json ./figures
# (if absent, the same script ships in the arXiv anc/ bundle)
# Figure 4 (conceptual drift zones) -> PDF
python3 git-scrapper/scripts/plot-fig04-drift.py
```

The six Mermaid diagrams (Figures 1, 2, 3, 5, 6, 7) are rendered from the `.mmd` sources with
`@mermaid-js/mermaid-cli`:

```bash
npm install -g @mermaid-js/mermaid-cli
mmdc -i figNN.mmd -o figNN.pdf -b transparent --pdfFit
```

## C. Rebuild the corpus from scratch (optional; needs a GitHub token)

Requires Node.js ≥ 20 and a GitHub personal access token (read-only, public scope).

```bash
tar -xzf git-scrapper-source.tar.gz && cd git-scrapper
cp .env.example .env          # add GITHUB_TOKEN=...
npm install
npm run db:migrate            # initialise the SQLite schema

# discover + analyse (stratified by star quartile; see Appendix A of the paper)
npm run analyze -- --discover=github-search --query="filename:CLAUDE.md stars:0..10 pushed:>2024-01-01" --limit=...
# ... repeat per query template in Appendix A; or resume:
npm run analyze -- --resume

npm run enrich:forks          # backfill isFork / parentFullName
npm run report                # writes output/report.json, organizations.txt, report.md
```

Because discovery samples a live, changing GitHub population, an exact re-run will not reproduce
the identical corpus; `dataset/report.json` and `analysis.db` are the frozen snapshot
(generated 2026-06-18, N=10,008 repositories) underlying the paper.

## D. Rebuild the article PDF

From the arXiv source bundle (`relaibuild-arxiv.tex`, `refs.bib`, `figures/`):

```bash
tectonic relaibuild-arxiv.tex          # single-pass; runs bibtex automatically
# or, with a TeX Live install:
latexmk -pdf relaibuild-arxiv.tex
```
