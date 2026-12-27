#!/usr/bin/env python3
"""Write results/r1/DATASET_PROVENANCE.json from the Zenodo API metadata that was
downloaded under results/r1/dataset_metadata/ and from the local dataset files
(paths given on the command line; the dataset itself is never committed).

Checks each downloaded file's MD5 against the Zenodo record checksum and records
its SHA-256, size and download time (KST).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import zoneinfo
from pathlib import Path

KST = zoneinfo.ZoneInfo("Asia/Seoul")

GALSTER_FILES = [
    "0_README.md", "repos_data.7z", "repos.csv.7z", "settings.csv", "hooks.csv",
    "mcp.csv", "context_files.csv", "skills.csv", "subagents.csv", "commands.csv", "rules.csv",
]
MADATHA_FILES = ["report.json", "prevalence-report-summary.json", "analysis.db", "LICENSE", "CITATION.cff"]


def md5_file(p: Path) -> str:
    h = hashlib.md5()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--galster-dir", required=True)
    ap.add_argument("--madatha-dir", required=True)
    ap.add_argument("--out", default="results/r1")
    args = ap.parse_args()

    out = Path(args.out)
    meta = out / "dataset_metadata"
    z_galster = json.load(open(meta / "zenodo_19375880_galster_dataset.json", encoding="utf-8"))
    z_pipe = json.load(open(meta / "zenodo_19375429_galster_pipeline.json", encoding="utf-8"))
    z_madatha = json.load(open(meta / "zenodo_20780913_madatha.json", encoding="utf-8"))

    def record_block(z: dict) -> dict:
        md = z.get("metadata", {})
        return {
            "record_id": z.get("id"),
            "doi": z.get("doi"),
            "conceptdoi": z.get("conceptdoi"),
            "title": md.get("title"),
            "version": md.get("version"),
            "license": md.get("license"),
            "publication_date": md.get("publication_date"),
            "access_right": md.get("access_right"),
            "api_url": f"https://zenodo.org/api/records/{z.get('id')}",
            "html_url": f"https://zenodo.org/records/{z.get('id')}",
        }

    def file_blocks(z: dict, local_dir: Path, names: list[str]) -> list[dict]:
        zf = {f["key"]: f for f in z.get("files", [])}
        blocks = []
        for name in names:
            p = local_dir / name
            st = os.stat(p)
            zf_rec = zf.get(name, {})
            md5 = md5_file(p)
            block = {
                "file": name,
                "size_bytes": st.st_size,
                "zenodo_md5": zf_rec.get("checksum"),
                "md5": md5,
                "md5_matches_zenodo": zf_rec.get("checksum") == f"md5:{md5}",
                "sha256": sha256_file(p),
                "downloaded_at_kst": datetime.datetime.fromtimestamp(st.st_mtime, KST).isoformat(timespec="seconds"),
                "download_url": zf_rec.get("links", {}).get("self"),
            }
            blocks.append(block)
        return blocks

    provenance = {
        "retrieved_at_kst": datetime.datetime.now(KST).isoformat(timespec="seconds"),
        "note": "dataset files are NOT committed to the repository; this file records DOI, licence, hashes and timestamps",
        "corpus_A_galster": {
            "record": record_block(z_galster),
            "pipeline_record": record_block(z_pipe),
            "license_note": "CC-BY-4.0 for the dataset compilation and metadata; the content of individual configuration files remains subject to the licence of its source repository (see 0_README.md)",
            "files": file_blocks(z_galster, Path(args.galster_dir), GALSTER_FILES),
            "extraction": {
                "archive": "repos_data.7z",
                "tool": "py7zr 1.1.5",
                "repo_directories": 4738,
                "filesystem_entries_in_repo_dirs": 18165,
                "regular_files": 18153,
                "symlinks": 12,
                "archive_members_expanded_by_narrowgate": 45,
            },
        },
        "corpus_B_madatha": {
            "record": record_block(z_madatha),
            "license_note": "data CC-BY-4.0, code MIT (see madatha_LICENSE.txt)",
            "files": file_blocks(z_madatha, Path(args.madatha_dir), MADATHA_FILES),
            "content_available": False,
            "content_note": "analysis.db file_records store paths and SHA-256 hashes, not file contents (README 'Privacy' section); narrowgate cannot be run on this corpus",
        },
        "related_work_kapner": {
            "paper": "arXiv:2609.07360v3 — Scanning the Harness: Configuration Exposures in AI Coding-Agent Supply Chains (Kapner, Soceanu, Petrunin, Gartner)",
            "scanner_repo": "https://github.com/redhat-community-ai-tools/harness-eval",
            "scanner_commit": "bf2a31579d5eada93a32b13c5907b004025b8fbe",
            "scanner_version": "8.3.0",
            "scanner_commit_date": "2026-12-18T16:04:35+02:00",
            "paper_scanner_version": "7.15.0 (scan commits eda472a / fad4a74, scans 2026-09-06)",
            "experiments_repo": "https://github.com/Benkapner/harness-eval-experiments",
            "experiments_repo_status": "HTTP 404 / 'Repository not found' on 2026-12-27 ~19:05 KST (expected commit 217b8620e8a7)",
            "consequence": "record-to-record comparison with the 3,171-repository corpus is impossible; the released scanner was run on the same Galster bundles instead",
        },
    }
    with open(out / "DATASET_PROVENANCE.json", "w", encoding="utf-8") as fh:
        json.dump(provenance, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")

    bad = [b["file"] for block in ("corpus_A_galster", "corpus_B_madatha")
           for b in provenance[block]["files"] if not b["md5_matches_zenodo"]]
    print(json.dumps({"files_checked": sum(len(provenance[k]["files"]) for k in ("corpus_A_galster", "corpus_B_madatha")),
                      "md5_mismatch": bad}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
