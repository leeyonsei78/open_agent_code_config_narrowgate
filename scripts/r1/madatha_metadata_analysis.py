#!/usr/bin/env python3
"""R1 dataset B: metadata-only analysis of the Madatha Zenodo record
(10.5281/zenodo.20780913, v1.0.0, CC-BY-4.0 data).

The record's SQLite store ``analysis.db`` keeps file paths, SHA-256 hashes and
permission-scope metadata — it does NOT keep file contents (README: "file_records
store file paths and hashes, not file contents").  narrowgate's admission gate is
a byte-level judgement, so the Madatha corpus cannot be scanned with narrowgate.

What this script does compute, honestly scoped:
  * corpus sizes (repositories, completed analyses, repositories with file records);
  * configuration path-family prevalence among the tracked files;
  * permission-scope strata (AI agent ad-hoc scopes vs GitHub Actions);
  * byte-identical overlap with the Galster snapshot (SHA-256 join).

Usage:
    python scripts/r1/madatha_metadata_analysis.py \
        --madatha-db /path/to/madatha/analysis.db \
        --galster-repos /path/to/galster/extracted/repos \
        --out results/r1
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import sqlite3
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from narrowgate.artifacts import classify_artifact  # noqa: E402
import hashlib  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifact_coverage import path_family  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--madatha-db", required=True)
    ap.add_argument("--galster-repos", required=True)
    ap.add_argument("--out", default="results/r1")
    args = ap.parse_args()

    out = Path(args.out)
    con = sqlite3.connect(args.madatha_db)
    cur = con.cursor()

    repos_total = cur.execute("select count(*) from repositories").fetchone()[0]
    repos_completed = cur.execute("select count(*) from repositories where status='COMPLETED'").fetchone()[0]
    repos_with_files = cur.execute("select count(distinct repositoryId) from file_records").fetchone()[0]
    files_total = cur.execute("select count(*) from file_records").fetchone()[0]

    fam = collections.Counter()
    rec_fam = collections.Counter()
    for (p,) in cur.execute("select filePath from file_records"):
        f = path_family(p)
        fam[f] += 1
        if classify_artifact(p) is not None:
            rec_fam[f] += 1

    strata = cur.execute(
        "select stratum, count(*), count(distinct repositoryId) from permission_scopes group by stratum"
    ).fetchall()

    # SHA-256 overlap with Galster file bytes
    gal_hashes: set[str] = set()
    gal_by_hash: dict[str, str] = {}
    for name in os.listdir(args.galster_repos):
        rd = os.path.join(args.galster_repos, name)
        if not os.path.isdir(rd):
            continue
        for dp, _dn, fn in os.walk(rd):
            for f in fn:
                p = os.path.join(dp, f)
                if os.path.islink(p):
                    continue
                try:
                    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
                except OSError:
                    continue
                gal_hashes.add(h)
                gal_by_hash.setdefault(h, f"{name.replace('§','/')} :: {os.path.relpath(p, rd)}")

    mad_hashes = [r[0] for r in cur.execute("select sha256Hash from file_records where sha256Hash is not null")]
    matched = [h for h in mad_hashes if h in gal_hashes]
    n_mad_hash = len(mad_hashes)

    # how many Madatha repositories contain at least one file byte-identical to a Galster file
    repo_match = cur.execute(
        "select count(distinct repositoryId) from file_records where sha256Hash in ({})".format(
            ",".join("?" for _ in set(matched)) or "''"
        ),
        list(set(matched))[:900],
    ).fetchone()[0] if matched else 0

    summary = {
        "source": "Zenodo 10.5281/zenodo.20780913 v1.0.0 (Madatha, 2026-06-20), analysis.db",
        "content_available": False,
        "content_note": "file_records store file paths and SHA-256 hashes, not file contents; narrowgate cannot be run on this corpus",
        "n_repositories": repos_total,
        "n_repositories_completed": repos_completed,
        "n_repositories_with_file_records": repos_with_files,
        "n_file_records": files_total,
        "file_records_by_path_family": dict(fam.most_common(25)),
        "file_records_recognized_by_narrowgate_registry": {
            "recognized": sum(rec_fam.values()),
            "unrecognized": files_total - sum(rec_fam.values()),
            "pct_recognized": round(100.0 * sum(rec_fam.values()) / files_total, 2),
        },
        "permission_scope_strata": [
            {"stratum": s, "rows": n, "repositories": r} for s, n, r in strata
        ],
        "sha256_overlap_with_galster": {
            "madatha_file_records_with_hash": n_mad_hash,
            "hashes_matching_galster_bytes": len(matched),
            "pct_of_hashed_records": round(100.0 * len(matched) / n_mad_hash, 2) if n_mad_hash else 0.0,
            "distinct_hashes_matching": len(set(matched)),
            "madatha_repositories_with_a_match": repo_match,
        },
    }
    with open(out / "madatha_metadata_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")

    with open(out / "madatha_path_families.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path_family", "file_records", "recognized_by_narrowgate"])
        for f, n in fam.most_common():
            w.writerow([f, n, rec_fam.get(f, 0)])

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
