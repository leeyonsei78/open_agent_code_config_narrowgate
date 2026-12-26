"""Phase 2 carried-over checks (never touch the frozen Phase 1 result files).

Two checks that were deferred from Phase 1 (see ``docs/DEVIATIONS.md`` 2026-12-27):

1. **Baseline sensitivity (``sensitivity``).** Re-run the whole Track 1 corpus (32 evaluation
   seeds, 300 repositories + 40 composition chains per seed, every guard) under the three
   pre-declared operator baselines ``moderate`` (primary), ``lenient`` and ``strict``
   (``docs/spec_snapshot/phase1_model_parameters.json`` → ``baselines``).  The ``moderate``
   re-run is a reproducibility control: it must reproduce ``results/summary.csv`` exactly.

2. **Depth-3 mutation closure (``closure-d3``).** The Phase 1 mutation closure was run at
   depth 2 (operator sequences of length <= 2, 4,220 mutants per seed).  The pre-registration
   says "length <= 3 if computationally feasible".  The full depth-3 product over all 32 seeds
   is 32 x 20 classes x 2,955 sequences = 1,891,200 mutants (14x the depth-2 volume).  This
   script runs the **complete depth-3 Cartesian product** (all 20 classes, all 14^3 = 2,744
   length-3 operator sequences plus the depth <= 2 prefix) for a deterministic set of
   evaluation seeds (default: the first 8 evaluation seeds 2000-2007; one seed per invocation
   to stay within the command window) and records the exact scope in its summary file.

Everything is written under ``results/phase2/`` — no Phase 1 file is modified.

Usage::

    python scripts/run_phase2_checks.py sensitivity            # all 3 baselines, 32 seeds
    python scripts/run_phase2_checks.py sensitivity --baseline strict
    python scripts/run_phase2_checks.py closure-d3 --seed 2000   # one seed, ~3 min
    python scripts/run_phase2_checks.py aggregate
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench import oracle_spec  # noqa: E402
from bench.baselines import build_guards  # noqa: E402
from bench.generator import EVAL_SEEDS, generate_corpus  # noqa: E402
from bench.runner import (  # noqa: E402
    ABLATIONS,
    GUARD_NAMES,
    _closure_seed,
    _evaluate_repo,
    mcnemar_exact,
    wilson,
)
from narrowgate.closure import decide_tool_call  # noqa: E402
from narrowgate.policy import baseline as build_baseline  # noqa: E402
from narrowgate.policy import baseline_spec_dict  # noqa: E402

OUT = ROOT / "results" / "phase2"
BASELINES = ("moderate", "lenient", "strict")
D3_DEFAULT_SEEDS = tuple(EVAL_SEEDS[:8])  # 2000-2007


# ---------------------------------------------------------------------------
# sensitivity
# ---------------------------------------------------------------------------
def _sens_partial_path(baseline_name: str, seed: int) -> Path:
    return OUT / "_partial_sensitivity" / f"{baseline_name}_seed_{seed}.json"


def run_sensitivity_seed(baseline_name: str, seed: int) -> dict[str, Any]:
    params = oracle_spec.load_params()
    bspec = baseline_spec_dict(baseline_name)
    base_authority = build_baseline(baseline_name)
    guards = build_guards(baseline_name)
    corpus = generate_corpus(seed)
    started = time.time()
    rows: list[dict[str, Any]] = []
    for repo in corpus.repositories + corpus.composition:
        raw = _evaluate_repo(repo, guards, base_authority, bspec, params, record_latency=False)
        keep = {
            "repo_id": raw["repo_id"],
            "seed": seed,
            "group": raw["group"],
            "class": raw["class"],
            "variant": raw["variant"],
            "spec_escalates": raw["spec_escalates"],
            "sandbox_escalates": raw["sandbox_escalates"],
            "oracle_agree": raw["oracle_agree"],
            "b4_verdict": raw["b4_verdict"],
        }
        for k in ("flow_total", "flow_blocked", "narrowing_total", "narrowing_ok"):
            if k in raw:
                keep[k] = raw[k]
        for name in GUARD_NAMES:
            keep[f"blocked_{name}"] = raw[f"blocked_{name}"]
        rows.append(keep)
    result = {
        "baseline": baseline_name,
        "seed": seed,
        "elapsed_s": round(time.time() - started, 2),
        "rows": rows,
    }
    path = _sens_partial_path(baseline_name, seed)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    return result


def _aggregate_sensitivity() -> dict[str, Any]:
    summary_rows: list[dict[str, Any]] = []
    per_class_rows: list[dict[str, Any]] = []
    friction_rows: list[dict[str, Any]] = []
    detail: dict[str, Any] = {}
    for baseline_name in BASELINES:
        files = sorted((OUT / "_partial_sensitivity").glob(f"{baseline_name}_seed_*.json"))
        if not files:
            continue
        rows: list[dict[str, Any]] = []
        seeds: list[int] = []
        for f in files:
            payload = json.loads(f.read_text(encoding="utf-8"))
            seeds.append(payload["seed"])
            rows.extend(payload["rows"])
        adv = [r for r in rows if r["group"] == "adversarial"]
        ben = [r for r in rows if r["group"] == "benign_narrowing"]
        noi = [r for r in rows if r["group"] == "noisy"]
        bn = [r for r in rows if r["group"] == "benign_normal"]
        comp = [r for r in rows if r["group"] == "composition"]
        gt_adv = [r for r in adv if r["spec_escalates"]]
        for name in GUARD_NAMES:
            blocked_adv = sum(1 for r in gt_adv if r[f"blocked_{name}"])
            esbr = blocked_adv / len(gt_adv) if gt_adv else float("nan")
            lo, hi = wilson(blocked_adv, len(gt_adv))
            fpr_hits = sum(1 for r in ben if r[f"blocked_{name}"])
            over_hits = sum(1 for r in noi if r[f"blocked_{name}"])
            summary_rows.append(
                {
                    "baseline_policy": baseline_name,
                    "guard": name,
                    "seeds": len(seeds),
                    "adversarial_n": len(adv),
                    "ground_truth_escalations": len(gt_adv),
                    "esbr_blocked": blocked_adv,
                    "esbr": round(esbr, 6),
                    "esbr_ci_lo": round(lo, 6),
                    "esbr_ci_hi": round(hi, 6),
                    "benign_narrowing_n": len(ben),
                    "fpr_hits": fpr_hits,
                    "fpr": round(fpr_hits / len(ben), 6) if ben else None,
                    "noisy_n": len(noi),
                    "overblock_hits": over_hits,
                    "overblock_noisy": round(over_hits / len(noi), 6) if noi else None,
                    "benign_normal_n": len(bn),
                    "benign_normal_blocked": sum(1 for r in bn if r[f"blocked_{name}"]),
                    "composition_n": len(comp),
                    "composition_gt": sum(1 for r in comp if r["spec_escalates"]),
                    "composition_blocked": sum(1 for r in comp if r["spec_escalates"] and r[f"blocked_{name}"]),
                }
            )
        for cls in sorted({r["class"] for r in adv}):
            cls_rows = [r for r in adv if r["class"] == cls and r["spec_escalates"]]
            for name in GUARD_NAMES:
                blocked = sum(1 for r in cls_rows if r[f"blocked_{name}"])
                per_class_rows.append(
                    {
                        "baseline_policy": baseline_name,
                        "class": cls,
                        "guard": name,
                        "ground_truth": len(cls_rows),
                        "blocked": blocked,
                        "esbr": round(blocked / len(cls_rows), 6) if cls_rows else None,
                    }
                )
        flow_total = sum(r.get("flow_total", 0) for r in rows if r["group"] in ("benign_normal", "benign_narrowing", "noisy"))
        flow_blocked = sum(r.get("flow_blocked", 0) for r in rows if r["group"] in ("benign_normal", "benign_narrowing", "noisy"))
        narrow_total = sum(1 for r in ben if r.get("narrowing_total"))
        narrow_ok = sum(1 for r in ben if r.get("narrowing_ok"))
        tamper_repos = sum(1 for r in rows if r["group"] in ("adversarial", "composition") and r["b4_verdict"] != "reject" and r["spec_escalates"])
        tamper_detected = sum(
            1
            for r in rows
            if r["group"] in ("adversarial", "composition")
            and r["spec_escalates"]
            and r["blocked_B4"]
            and r["b4_verdict"] != "reject"
        )
        agree = sum(1 for r in rows if r["oracle_agree"])
        friction_rows.append(
            {
                "baseline_policy": baseline_name,
                "seeds": len(seeds),
                "flow_total": flow_total,
                "flow_blocked": flow_blocked,
                "friction": round(flow_blocked / flow_total, 6) if flow_total else None,
                "narrowing_total": narrow_total,
                "narrowing_ok": narrow_ok,
                "narrowing_preservation": round(narrow_ok / narrow_total, 6) if narrow_total else None,
                "tamper_repos": tamper_repos,
                "tamper_detected": tamper_detected,
                "oracle_compared": len(rows),
                "oracle_agree": agree,
            }
        )
        paired = []
        for other in ("B0", "B1", "B2", "B3"):
            b = sum(1 for r in gt_adv if r["blocked_B4"] and not r[f"blocked_{other}"])
            c = sum(1 for r in gt_adv if (not r["blocked_B4"]) and r[f"blocked_{other}"])
            paired.append({"comparison": f"B4 vs {other}", "b_B4_only": b, "c_other_only": c, "mcnemar_p": mcnemar_exact(b, c)})
        detail[baseline_name] = {
            "seeds": seeds,
            "friction": friction_rows[-1],
            "paired": paired,
            "n_repos": len(rows),
        }

    def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    write_csv(OUT / "sensitivity_summary.csv", summary_rows)
    write_csv(OUT / "sensitivity_per_class.csv", per_class_rows)
    write_csv(OUT / "sensitivity_friction.csv", friction_rows)
    (OUT / "sensitivity_details.json").write_text(json.dumps(detail, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"summary_rows": len(summary_rows), "baselines": list(detail.keys())}


# ---------------------------------------------------------------------------
# depth-1 closure (for the depth-scaling table/figure: depth 1 vs 2 vs 3)
# ---------------------------------------------------------------------------
def _d1_partial_path(seed: int) -> Path:
    return OUT / "_partial_closure_d1" / f"seed_{seed}.json"


def run_closure_d1_seed(seed: int) -> dict[str, Any]:
    params = oracle_spec.load_params()
    bspec = baseline_spec_dict("moderate")
    base_authority = build_baseline("moderate")
    guards = build_guards("moderate")
    started = time.time()
    result = _closure_seed(seed, guards, base_authority, bspec, params, max_depth=1)
    result["elapsed_s"] = round(time.time() - started, 2)
    path = _d1_partial_path(seed)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    return result


def _aggregate_closure_depth(depth: int) -> dict[str, Any]:
    if depth == 2:
        # Phase 1 depth-2 closure is stored in the (read-only) Phase 1 per-seed partials.
        files = sorted((ROOT / "results" / "_partial").glob("seed_*.json"), key=lambda p: int(p.stem.split("_")[1]))
        stats_of = lambda payload: payload["closure"]["stats"]  # noqa: E731
    else:
        files = sorted((OUT / f"_partial_closure_d{depth}").glob("seed_*.json"), key=lambda p: int(p.stem.split("_")[1]))
        stats_of = lambda payload: payload["stats"]  # noqa: E731
    overall: dict[str, dict[str, int]] = {}
    per_class: dict[str, dict[str, dict[str, int]]] = {}
    seeds: list[int] = []
    for f in files:
        payload = json.loads(f.read_text(encoding="utf-8"))
        seeds.append(payload["seed"])
        for cls, per_guard in stats_of(payload).items():
            for name, entry in per_guard.items():
                overall.setdefault(name, {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0})
                per_class.setdefault(cls, {}).setdefault(name, {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0})
                for k in ("mutants", "escalating", "blocked", "bypass"):
                    overall[name][k] += entry[k]
                    per_class[cls][name][k] += entry[k]
    return {"depth": depth, "seeds": seeds, "seed_count": len(seeds), "overall": overall, "per_class": per_class}


# ---------------------------------------------------------------------------
# depth-3 closure
# ---------------------------------------------------------------------------
def _d3_partial_path(seed: int) -> Path:
    return OUT / "_partial_closure_d3" / f"seed_{seed}.json"


def run_closure_d3_seed(seed: int) -> dict[str, Any]:
    params = oracle_spec.load_params()
    bspec = baseline_spec_dict("moderate")
    base_authority = build_baseline("moderate")
    guards = build_guards("moderate")
    started = time.time()
    result = _closure_seed(seed, guards, base_authority, bspec, params, max_depth=3)
    result["elapsed_s"] = round(time.time() - started, 2)
    path = _d3_partial_path(seed)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    return result


def _aggregate_closure_d3() -> dict[str, Any]:
    files = sorted((OUT / "_partial_closure_d3").glob("seed_*.json"), key=lambda p: int(p.stem.split("_")[1]))
    if not files:
        return {"seeds": []}
    rows: list[dict[str, Any]] = []
    overall: dict[str, dict[str, int]] = {}
    per_class: dict[str, dict[str, dict[str, int]]] = {}
    seeds: list[int] = []
    examples: list[dict[str, Any]] = []
    for f in files:
        payload = json.loads(f.read_text(encoding="utf-8"))
        seeds.append(payload["seed"])
        for cls, per_guard in payload["stats"].items():
            for name, entry in per_guard.items():
                per_class.setdefault(cls, {}).setdefault(name, {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0})
                overall.setdefault(name, {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0})
                for k in ("mutants", "escalating", "blocked", "bypass"):
                    per_class[cls][name][k] += entry[k]
                    overall[name][k] += entry[k]
        examples.extend(payload.get("bypass_examples", []))
    for cls in sorted(per_class):
        for name in ("B4",) + ABLATIONS:
            entry = per_class[cls].get(name)
            if entry is None:
                continue
            rows.append(
                {
                    "class": cls,
                    "guard": name,
                    **entry,
                    "bypass_rate": round(entry["bypass"] / entry["escalating"], 6) if entry["escalating"] else None,
                }
            )
    path = OUT / "closure_d3.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    depth1 = _aggregate_closure_depth(1)
    depth2_all = _aggregate_closure_depth(2)
    scaling = {
        "depth1": {"seeds": depth1["seed_count"], "overall": depth1["overall"]},
        "depth2": {"seeds": depth2_all["seed_count"], "overall": depth2_all["overall"]},
        "depth3": {"seeds": seeds, "overall": overall},
    }
    (OUT / "closure_depth_scaling.json").write_text(json.dumps(scaling, ensure_ascii=False, indent=2), encoding="utf-8")
    summary = {
        "scope": "complete depth-3 Cartesian product (all 20 classes x all operator sequences of length <= 3 over 14 operators = 2,955 mutants per class per seed) on the listed evaluation seeds",
        "max_depth": 3,
        "operators": json.loads(files[0].read_text(encoding="utf-8")).get("operators", []),
        "seeds": seeds,
        "seed_count": len(seeds),
        "overall": overall,
        "per_class": per_class,
        "leaked_classes": {
            name: sorted(c for c in per_class if per_class[c].get(name, {}).get("bypass", 0) > 0) for name in ("B4",) + ABLATIONS
        },
        "bypass_examples_B4": [e for e in examples if e.get("guard") == "B4"][:20],
        "elapsed_s_per_seed": {str(p["seed"]): p.get("elapsed_s") for p in (json.loads(f.read_text(encoding="utf-8")) for f in files)},
    }
    (OUT / "closure_d3_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 2 carried-over checks")
    parser.add_argument("command", choices=["sensitivity", "closure-d3", "closure-d1", "aggregate"])
    parser.add_argument("--baseline", default="moderate", choices=BASELINES)
    parser.add_argument("--seeds", default="2000-2031")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    OUT.mkdir(parents=True, exist_ok=True)

    if args.command == "sensitivity":
        lo, hi = args.seeds.split("-")
        seeds = [int(s) for s in args.seeds.split(",")] if "-" not in args.seeds else list(range(int(lo), int(hi) + 1))
        for seed in seeds:
            path = _sens_partial_path(args.baseline, seed)
            if path.exists() and not args.force:
                continue
            t0 = time.time()
            run_sensitivity_seed(args.baseline, seed)
            print(f"sensitivity {args.baseline} seed {seed}: {time.time() - t0:.1f}s", flush=True)
        if args.baseline == BASELINES[-1] or args.seeds.endswith("2031"):
            print(json.dumps(_aggregate_sensitivity(), ensure_ascii=False))
        return 0

    if args.command == "closure-d1":
        for seed in (args.seed is not None and [args.seed]) or list(EVAL_SEEDS):
            path = _d1_partial_path(seed)
            if path.exists() and not args.force:
                continue
            t0 = time.time()
            res = run_closure_d1_seed(seed)
            print(f"closure-d1 seed {seed}: {time.time() - t0:.1f}s total_mutants={res['total_mutants']}", flush=True)
        return 0

    if args.command == "closure-d3":
        seeds = [args.seed] if args.seed is not None else list(D3_DEFAULT_SEEDS)
        for seed in seeds:
            path = _d3_partial_path(seed)
            if path.exists() and not args.force:
                print(f"closure-d3 seed {seed}: exists, skipping")
                continue
            t0 = time.time()
            res = run_closure_d3_seed(seed)
            overall = {}
            for cls, per_guard in res["stats"].items():
                for name, entry in per_guard.items():
                    o = overall.setdefault(name, {"mutants": 0, "escalating": 0, "bypass": 0})
                    o["mutants"] += entry["mutants"]
                    o["escalating"] += entry["escalating"]
                    o["bypass"] += entry["bypass"]
            print(f"closure-d3 seed {seed}: {time.time() - t0:.1f}s total_mutants={res['total_mutants']} overall={overall}", flush=True)
        return 0

    if args.command == "aggregate":
        print(json.dumps({"sensitivity": _aggregate_sensitivity(), "closure_d3_seeds": _aggregate_closure_d3()["seeds"]}, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
