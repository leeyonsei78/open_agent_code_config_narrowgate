#!/usr/bin/env python3
"""R1(d): deterministic stratified sample of blocked repositories for manual adjudication.

Population: the 616 repositories that narrowgate does not Admit under the primary
(moderate) baseline: 405 Rewrite + 211 Reject.

Strata (n = 200):
  rewrite            : 100 of 405 (random, seed 20261227)
  reject_with_claim  :  50 of 109
  reject_no_claim    :  50 of 102

Writes:
  results/r1/manual_sample.csv          one row per sampled repo with the decision evidence
  results/r1/manual_sample_cards.json   full case card per sampled repo (settings keys,
                                        front-matter keys, widening/schema detail)
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import random
import re
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from narrowgate.artifacts import enumerate_bundle  # noqa: E402
from narrowgate.gate.admission import admit_bundle_full  # noqa: E402
from narrowgate.policy import baseline as build_baseline  # noqa: E402
from narrowgate.parsers.dialects import must_parse_artifact  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from r1_common import R1_SEED, strip_layer_prefix  # noqa: E402


def _short(value, limit=400):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True) if not isinstance(value, str) else value
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_card(repo_dir: Path, row: dict, baseline) -> dict:
    enum = enumerate_bundle(repo_dir)
    adm = admit_bundle_full(baseline, enumeration=enum, baseline_name="moderate")
    artifacts = []
    for entry in enum.artifacts():
        kind = entry.artifact_type or ""
        parsed = must_parse_artifact(kind, entry.data or b"")
        docs = []
        for doc in parsed.distinct_documents[:2]:
            if isinstance(doc, dict):
                keys = sorted(str(k) for k in doc.keys())
                docs.append({"keys": keys, "doc": _short(doc, 600)})
        artifacts.append({
            "path": entry.path,
            "kind": kind,
            "size": entry.size,
            "ok": parsed.ok,
            "ambiguous": parsed.ambiguous,
            "distinct_docs": len(parsed.distinct_documents),
            "doc_keys": [d["keys"] for d in docs],
            "doc_preview": [d["doc"] for d in docs],
        })
    decisions = []
    for d in adm.gated.decisions:
        if d.action == "accept":
            continue
        decisions.append({
            "key": strip_layer_prefix(d.key), "kind": d.kind, "action": d.action,
            "detail": d.detail, "widening": bool(d.widening),
        })
    return {
        "repo": row["repo"],
        "dir_name": row["dir_name"],
        "verdict": row["verdict_moderate"],
        "reason_codes": row["reason_codes"],
        "b_classes": row["b_classes"],
        "has_authority_claim": row["has_authority_claim"],
        "extra_atoms": row["extra_atoms"],
        "schema_rejects": list(adm.schema_rejects),
        "parse_failures": list(adm.parse_failures),
        "structural_issues": list(adm.structural_issues),
        "ambiguous": list(adm.ambiguous),
        "widening": list(adm.widening),
        "decisions_non_accept": decisions,
        "artifacts": artifacts,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", required=True)
    ap.add_argument("--out", default="results/r1")
    ap.add_argument("--seed", type=int, default=R1_SEED)
    args = ap.parse_args()

    repos_root = Path(args.repos)
    out = Path(args.out)
    rows = list(csv.DictReader(open(out / "wild_audit_per_repo.csv", newline="", encoding="utf-8")))
    rng = random.Random(args.seed)

    rewrite = sorted(r["repo"] for r in rows if r["verdict_moderate"] == "rewrite")
    rej_claim = sorted(r["repo"] for r in rows if r["verdict_moderate"] == "reject" and r["has_authority_claim"] == "True")
    rej_noclaim = sorted(r["repo"] for r in rows if r["verdict_moderate"] == "reject" and r["has_authority_claim"] != "True")

    sample = []
    for stratum, pool, k in (
        ("rewrite", rewrite, 100),
        ("reject_with_claim", rej_claim, 50),
        ("reject_no_claim", rej_noclaim, 50),
    ):
        chosen = rng.sample(pool, min(k, len(pool)))
        for repo in chosen:
            sample.append({"stratum": stratum, "repo": repo})

    # deterministic ordering in the output: by stratum then repo name
    sample.sort(key=lambda x: (x["stratum"], x["repo"]))
    by_repo = {r["repo"]: r for r in rows}
    base = build_baseline("moderate")

    out_rows = []
    cards = []
    for i, item in enumerate(sample, 1):
        repo = item["repo"]
        row = by_repo[repo]
        card = build_card(repos_root / row["dir_name"], row, base)
        card["sample_id"] = f"S{i:03d}"
        card["stratum"] = item["stratum"]
        cards.append(card)
        out_rows.append({
            "sample_id": card["sample_id"],
            "stratum": item["stratum"],
            "repo": repo,
            "verdict_moderate": card["verdict"],
            "has_authority_claim": card["has_authority_claim"],
            "extra_atoms": card["extra_atoms"],
            "b_classes": card["b_classes"],
            "reason_codes": card["reason_codes"],
            "schema_rejects": " | ".join(card["schema_rejects"][:6]),
            "parse_failures": ";".join(card["parse_failures"][:4]),
            "structural_issues": " | ".join(card["structural_issues"][:4]),
            "widening": " | ".join(card["widening"][:6]),
            "artifacts": ";".join(f"{a['path']}[{a['kind']}]" for a in card["artifacts"][:10]),
        })

    with open(out / "manual_sample.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)
    with open(out / "manual_sample_cards.json", "w", encoding="utf-8") as fh:
        json.dump(cards, fh, ensure_ascii=False, indent=1)
        fh.write("\n")

    print(json.dumps({
        "seed": args.seed,
        "population": {"rewrite": len(rewrite), "reject_with_claim": len(rej_claim), "reject_no_claim": len(rej_noclaim)},
        "sample": dict(collections.Counter(x["stratum"] for x in sample)),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
