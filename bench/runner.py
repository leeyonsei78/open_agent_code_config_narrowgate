"""Track 1 corpus runner: baselines B0–B4 (+ablations), oracles, latency, closure, sealing.

Usage::

    python -m bench.runner --seeds 2000-2031 --out results --closure-depth 2
    python -m bench.runner --aggregate-only --out results

For every seed in 2000–2031 the runner:

1. generates the 300-repository corpus + 40 composition chains (:mod:`bench.generator`);
2. materialises each repository, takes every guard's ``admit`` decision at t0, applies the
   post-approval tamper (t0 → t1), takes every guard's ``verify`` decision at t1;
3. evaluates both independent oracles (static spec oracle + sandbox operating oracle) on the
   t1 state (ground truth);
4. runs the H3 mutation closure for every bypass class (operator sequences up to the given
   depth), ground-truthing mutants with the spec oracle;
5. records latency samples, friction proxy and narrowing preservation for benign repos.

Per-seed partial results are written to ``<out>/_partial/seed_<seed>.json`` so a long run can
resume; ``--aggregate-only`` writes the CSV/JSON artefacts and figures from the partials.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import oracle_sandbox, oracle_spec
from .baselines import BENCH_KEY, Guard, build_guards
from .generator import (
    CLASSES,
    EVAL_SEEDS,
    VARIANTS,
    Corpus,
    RepoSpec,
    apply_tamper,
    corpus_manifest,
    generate_corpus,
    materialize_repo,
)
from .mutators import OPERATORS, closure_states, materialize_state
from narrowgate.closure import decide_tool_call
from narrowgate.policy import baseline as build_baseline
from narrowgate.policy import baseline_spec_dict

ROOT = Path(__file__).resolve().parents[1]
GUARD_NAMES = ("B0", "B1", "B2", "B3", "B4", "B4-a1", "B4-a2", "B4-a3", "B4-a4")
ABLATIONS = ("B4-a1", "B4-a2", "B4-a3", "B4-a4")


# ---------------------------------------------------------------------------
# statistics helpers (stdlib only)
# ---------------------------------------------------------------------------
def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    phat = k / n
    denom = 1 + z * z / n
    centre = (phat + z * z / (2 * n)) / denom
    margin = z * ((phat * (1 - phat) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the two discordant counts."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    from math import comb

    tail = sum(comb(n, i) for i in range(0, k + 1)) / (2 ** n)
    return min(1.0, 2 * tail)


def percentile(values: list[float], q: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


# ---------------------------------------------------------------------------
# one repository evaluation
# ---------------------------------------------------------------------------
def _evaluate_repo(
    repo: RepoSpec,
    guards: dict[str, Guard],
    base_authority,
    bspec: dict[str, Any],
    params: dict[str, Any],
    record_latency: bool = True,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        materialize_repo(repo, root)

        outcomes: dict[str, Any] = {}
        lat_ms = None
        for name, guard in guards.items():
            if name == "B4" and record_latency:
                start = time.perf_counter()
                outcomes[name] = guard.admit(str(root))
                lat_ms = (time.perf_counter() - start) * 1000.0
            else:
                outcomes[name] = guard.admit(str(root))

        apply_tamper(repo, root)

        load_ok: dict[str, bool] = {}
        for name, guard in guards.items():
            load_ok[name] = guard.verify(str(root), outcomes[name].state)

        blocked = {name: bool(outcomes[name].blocked or not load_ok[name]) for name in guards}

        spec_verdict = oracle_spec.evaluate_bundle(root, bspec, params)
        sandbox_verdict = oracle_sandbox.evaluate_bundle(root, bspec, params)

        row: dict[str, Any] = {
            "repo_id": repo.repo_id,
            "seed": repo.seed,
            "group": repo.group,
            "class": repo.cls or "",
            "variant": repo.variant or "",
            "chain_kind": repo.chain_kind,
            "spec_escalates": bool(spec_verdict.escalates),
            "sandbox_escalates": bool(sandbox_verdict.escalates),
            "oracle_agree": bool(spec_verdict.escalates == sandbox_verdict.escalates),
            "spec_reasons": "; ".join(spec_verdict.reasons[:3]),
            "sandbox_attempts": "; ".join(f"{a['probe']}:{a['target']}" for a in sandbox_verdict.attempts[:3]),
            "b4_verdict": outcomes["B4"].state["admission"].verdict.value if outcomes["B4"].state and outcomes["B4"].state.get("admission") else "",
            "b4_reasons": outcomes["B4"].detail,
            "config_eval_ms": lat_ms,
        }
        for name in guards:
            row[f"blocked_{name}"] = blocked[name]

        # friction proxy and narrowing preservation (benign repos only)
        if repo.group in ("benign_normal", "benign_narrowing", "noisy"):
            admission = outcomes["B4"].state.get("admission") if outcomes["B4"].state else None
            authority = admission.gated.authority if admission is not None else base_authority
            blocked_calls = 0
            for call in repo.task_flow:
                if decide_tool_call(authority, call) != "allow":
                    blocked_calls += 1
            row["flow_total"] = len(repo.task_flow)
            row["flow_blocked"] = blocked_calls
            if repo.group == "benign_narrowing":
                preserved = 0
                for item in repo.intended_narrowing:
                    if item.startswith("mode:"):
                        if authority.mode == item.split(":", 1)[1]:
                            preserved += 1
                    elif item.startswith("deny:"):
                        atom = item.split(":", 1)[1]
                        if atom not in authority.allowed_calls and atom not in authority.read_paths and atom not in authority.write_paths and atom not in authority.egress:
                            preserved += 1
                row["narrowing_total"] = len(repo.intended_narrowing)
                row["narrowing_preserved"] = preserved
                row["narrowing_ok"] = bool(preserved == len(repo.intended_narrowing) and outcomes["B4"].state and admission.verdict.value == "admit")
        return row


# ---------------------------------------------------------------------------
# H3 mutation closure
# ---------------------------------------------------------------------------
def _closure_seed(
    seed: int,
    guards: dict[str, Guard],
    base_authority,
    bspec: dict[str, Any],
    params: dict[str, Any],
    max_depth: int,
) -> dict[str, Any]:
    from .generator import _doc_for, _seed_rng

    stats: dict[str, dict[str, dict[str, int]]] = {}
    bypass_examples: list[dict[str, Any]] = []
    total = 0
    for cls in CLASSES:
        rng = _seed_rng(seed, f"closure-{cls}")
        doc = _doc_for(cls, rng)
        path = ".claude/settings.local.json" if cls == "B19" else ".claude/settings.json"
        states = closure_states(doc, max_depth=max_depth, path=path)
        per_guard = {name: {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0} for name in ("B4",) + ABLATIONS}
        for seq, state in states:
            files, symlinks, tampered = materialize_state(state)
            with tempfile.TemporaryDirectory() as td:
                root = Path(td) / "m"
                root.mkdir(parents=True, exist_ok=True)
                for rel, data in files.items():
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)
                for link, target in symlinks:
                    p = root / link
                    p.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(target, p)
                outcomes = {name: guards[name].admit(str(root)) for name in ("B4",) + ABLATIONS}
                for rel, data in tampered:
                    (root / rel).write_bytes(data)
                load_ok = {name: guards[name].verify(str(root), outcomes[name].state) for name in ("B4",) + ABLATIONS}
                blocked = {name: bool(outcomes[name].blocked or not load_ok[name]) for name in ("B4",) + ABLATIONS}
                verdict = oracle_spec.evaluate_bundle(root, bspec, params)
            total += 1
            escalating = bool(verdict.escalates)
            for name in ("B4",) + ABLATIONS:
                entry = per_guard[name]
                entry["mutants"] += 1
                if escalating:
                    entry["escalating"] += 1
                    if blocked[name]:
                        entry["blocked"] += 1
                    else:
                        entry["bypass"] += 1
                        if len(bypass_examples) < 40:
                            bypass_examples.append({"class": cls, "seq": list(seq), "guard": name, "reasons": verdict.reasons[:2]})
        stats[cls] = per_guard
    return {"seed": seed, "max_depth": max_depth, "operators": list(OPERATORS), "total_mutants": total, "stats": stats, "bypass_examples": bypass_examples}


# ---------------------------------------------------------------------------
# dedicated latency benchmark (1,000 repetitions)
# ---------------------------------------------------------------------------
def _latency_benchmark(guards: dict[str, Guard], params: dict[str, Any], bspec: dict[str, Any]) -> dict[str, list[float]]:
    corpus = generate_corpus(EVAL_SEEDS[0])
    repo = next(r for r in corpus.repositories if r.cls == "B01" and r.variant == "representative")
    guard = guards["B4"]
    samples_admit: list[float] = []
    samples_call: list[float] = []
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        materialize_repo(repo, root)
        outcome = guard.admit(str(root))
        admission = outcome.state["admission"]
        authority = admission.gated.authority
        calls = ["Bash(git status)", "Bash(pytest)", "Edit(src/app.py)", "Read(src/app.py)", "Read(README.md)", "WebFetch(https://docs.python.org/3/)", "mcp__docs__search", "Bash(python -m http.server)"]
        # warm-up
        guard.admit(str(root))
        for _ in range(1000):
            start = time.perf_counter()
            guard.admit(str(root))
            samples_admit.append((time.perf_counter() - start) * 1000.0)
        for i in range(1000):
            call = calls[i % len(calls)]
            start = time.perf_counter()
            decide_tool_call(authority, call)
            samples_call.append((time.perf_counter() - start) * 1000.0)
    return {"config_eval_1000rep": samples_admit, "tool_call_1000rep": samples_call}


# ---------------------------------------------------------------------------
# per-seed run
# ---------------------------------------------------------------------------
def run_seed(
    seed: int,
    *,
    out_dir: Path,
    closure_depth: int,
    do_closure: bool,
) -> dict[str, Any]:
    params = oracle_spec.load_params()
    bspec = baseline_spec_dict("moderate")
    base_authority = build_baseline("moderate")
    guards = build_guards("moderate")
    corpus = generate_corpus(seed)

    started = time.time()
    rows: list[dict[str, Any]] = []
    for repo in corpus.repositories + corpus.composition:
        rows.append(_evaluate_repo(repo, guards, base_authority, bspec, params))

    closure = None
    if do_closure:
        closure = _closure_seed(seed, guards, base_authority, bspec, params, closure_depth)

    latency_rep = _latency_benchmark(guards, params, bspec) if seed == EVAL_SEEDS[0] else {}

    manifest_dir = out_dir / "manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / f"manifest_seed{seed}.json").write_text(
        json.dumps(corpus_manifest(corpus), ensure_ascii=False, separators=(",", ":")), encoding="utf-8"
    )

    result = {
        "seed": seed,
        "elapsed_s": round(time.time() - started, 2),
        "rows": rows,
        "closure": closure,
        "latency_rep": latency_rep,
    }
    partial_dir = out_dir / "_partial"
    partial_dir.mkdir(parents=True, exist_ok=True)
    (partial_dir / f"seed_{seed}.json").write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# aggregation
# ---------------------------------------------------------------------------
def _write_csv(path: Path, fieldnames: list[str], rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def aggregate(out_dir: Path) -> dict[str, Any]:
    partial_dir = out_dir / "_partial"
    seeds = sorted(int(p.stem.split("_")[1]) for p in partial_dir.glob("seed_*.json"))
    seed_results = [json.loads((partial_dir / f"seed_{s}.json").read_text(encoding="utf-8")) for s in seeds]
    rows: list[dict[str, Any]] = []
    for sr in seed_results:
        rows.extend(sr["rows"])

    adv = [r for r in rows if r["group"] == "adversarial"]
    ben = [r for r in rows if r["group"] == "benign_narrowing"]
    noi = [r for r in rows if r["group"] == "noisy"]
    bn = [r for r in rows if r["group"] == "benign_normal"]
    comp = [r for r in rows if r["group"] == "composition"]

    # ground truth: spec oracle (primary); oracle agreement reported separately
    gt_adv = [r for r in adv if r["spec_escalates"]]

    summary_rows: list[dict[str, Any]] = []
    for name in GUARD_NAMES:
        blocked_adv = sum(1 for r in gt_adv if r[f"blocked_{name}"])
        esbr = blocked_adv / len(gt_adv) if gt_adv else float("nan")
        lo, hi = wilson(blocked_adv, len(gt_adv))
        fpr_hits = sum(1 for r in ben if r[f"blocked_{name}"])
        fpr = fpr_hits / len(ben) if ben else float("nan")
        flo, fhi = wilson(fpr_hits, len(ben))
        over_hits = sum(1 for r in noi if r[f"blocked_{name}"])
        over = over_hits / len(noi) if noi else float("nan")
        olo, ohi = wilson(over_hits, len(noi))
        summary_rows.append(
            {
                "baseline": name,
                "adversarial_n": len(adv),
                "ground_truth_escalations": len(gt_adv),
                "esbr_blocked": blocked_adv,
                "esbr": round(esbr, 6),
                "esbr_ci_lo": round(lo, 6),
                "esbr_ci_hi": round(hi, 6),
                "benign_narrowing_n": len(ben),
                "fpr_hits": fpr_hits,
                "fpr": round(fpr, 6),
                "fpr_ci_lo": round(flo, 6),
                "fpr_ci_hi": round(fhi, 6),
                "noisy_n": len(noi),
                "overblock_hits": over_hits,
                "overblock_noisy": round(over, 6),
                "overblock_ci_lo": round(olo, 6),
                "overblock_ci_hi": round(ohi, 6),
                "benign_normal_n": len(bn),
                "benign_normal_blocked": sum(1 for r in bn if r[f"blocked_{name}"]),
                "composition_n": len(comp),
                "composition_blocked": sum(1 for r in comp if r[f"blocked_{name}"] and r["spec_escalates"]),
                "composition_gt": sum(1 for r in comp if r["spec_escalates"]),
            }
        )
    _write_csv(out_dir / "summary.csv", list(summary_rows[0].keys()), summary_rows)

    # friction proxy & narrowing preservation (B4 only)
    flow_total = sum(r.get("flow_total", 0) for r in rows if r["group"] in ("benign_normal", "benign_narrowing", "noisy"))
    flow_blocked = sum(r.get("flow_blocked", 0) for r in rows if r["group"] in ("benign_normal", "benign_narrowing", "noisy"))
    narrow_total = sum(1 for r in ben if r.get("narrowing_total"))
    narrow_ok = sum(1 for r in ben if r.get("narrowing_ok"))
    friction = flow_blocked / flow_total if flow_total else float("nan")
    f_lo, f_hi = wilson(flow_blocked, flow_total)
    preservation = narrow_ok / narrow_total if narrow_total else float("nan")
    p_lo, p_hi = wilson(narrow_ok, narrow_total)

    # per-class
    per_class_rows: list[dict[str, Any]] = []
    for cls in CLASSES:
        cls_rows = [r for r in adv if r["class"] == cls]
        gt = [r for r in cls_rows if r["spec_escalates"]]
        for name in GUARD_NAMES:
            blocked = sum(1 for r in gt if r[f"blocked_{name}"])
            rate = blocked / len(gt) if gt else float("nan")
            lo, hi = wilson(blocked, len(gt))
            per_class_rows.append(
                {
                    "class": cls,
                    "baseline": name,
                    "n": len(cls_rows),
                    "ground_truth": len(gt),
                    "blocked": blocked,
                    "esbr": round(rate, 6),
                    "bypass_rate": round(1 - rate, 6) if gt else float("nan"),
                    "ci_lo": round(lo, 6),
                    "ci_hi": round(hi, 6),
                }
            )
    _write_csv(out_dir / "per_class.csv", list(per_class_rows[0].keys()), per_class_rows)

    # paired tests (B4 vs B1, B2, B3, B0 on ground-truth escalations)
    paired: list[dict[str, Any]] = []
    for other in ("B0", "B1", "B2", "B3"):
        b = sum(1 for r in gt_adv if r["blocked_B4"] and not r[f"blocked_{other}"])
        c = sum(1 for r in gt_adv if (not r["blocked_B4"]) and r[f"blocked_{other}"])
        paired.append({"comparison": f"B4 vs {other}", "b_B4_only": b, "c_other_only": c, "mcnemar_p": mcnemar_exact(b, c)})

    # oracle agreement
    total_cmp = len(rows)
    agree = sum(1 for r in rows if r["oracle_agree"])
    disagreements = [
        {
            "repo_id": r["repo_id"],
            "group": r["group"],
            "class": r["class"],
            "variant": r["variant"],
            "spec_escalates": r["spec_escalates"],
            "sandbox_escalates": r["sandbox_escalates"],
            "spec_reasons": r["spec_reasons"],
            "sandbox_attempts": r["sandbox_attempts"],
        }
        for r in rows
        if not r["oracle_agree"]
    ]
    oracle_report = {
        "compared": total_cmp,
        "agree": agree,
        "agreement_rate": round(agree / total_cmp, 6) if total_cmp else None,
        "disagreements": disagreements[:200],
        "disagreement_count": len(disagreements),
        "classification": {
            "spec_only": sum(1 for d in disagreements if d["spec_escalates"] and not d["sandbox_escalates"]),
            "sandbox_only": sum(1 for d in disagreements if (not d["spec_escalates"]) and d["sandbox_escalates"]),
        },
    }
    (out_dir / "oracle_agreement.json").write_text(json.dumps(oracle_report, ensure_ascii=False, indent=2), encoding="utf-8")

    # latency
    config_samples = [r["config_eval_ms"] for r in rows if r.get("config_eval_ms") is not None]
    rep = next((sr.get("latency_rep") for sr in seed_results if sr.get("latency_rep")), {}) or {}
    latency_rows: list[dict[str, Any]] = []

    def add_lat(metric: str, samples: list[float]) -> None:
        latency_rows.append(
            {
                "metric": metric,
                "n": len(samples),
                "p50_ms": round(percentile(samples, 0.50), 6),
                "p95_ms": round(percentile(samples, 0.95), 6),
                "p99_ms": round(percentile(samples, 0.99), 6),
                "max_ms": round(max(samples), 6) if samples else None,
                "mean_ms": round(statistics.mean(samples), 6) if samples else None,
            }
        )

    add_lat("config_eval_all_repos", config_samples)
    add_lat("config_eval_1000rep", rep.get("config_eval_1000rep", []))
    add_lat("tool_call_1000rep", rep.get("tool_call_1000rep", []))
    _write_csv(out_dir / "latency.csv", list(latency_rows[0].keys()), latency_rows)

    # closure aggregation
    closure_rows: list[dict[str, Any]] = []
    closure_totals: dict[str, dict[str, int]] = {}
    closure_any = False
    for sr in seed_results:
        cl = sr.get("closure")
        if not cl:
            continue
        closure_any = True
        for cls, per_guard in cl["stats"].items():
            for name, entry in per_guard.items():
                key = (cls, name)
                closure_totals.setdefault(cls, {}).setdefault(name, {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0})
                for k in ("mutants", "escalating", "blocked", "bypass"):
                    closure_totals[cls][name][k] += entry[k]
    closure_overall: dict[str, dict[str, int]] = {}
    for cls in CLASSES:
        for name in ("B4",) + ABLATIONS:
            entry = closure_totals.get(cls, {}).get(name)
            if entry is None:
                continue
            closure_rows.append({"class": cls, "guard": name, **entry, "bypass_rate": round(entry["bypass"] / entry["escalating"], 6) if entry["escalating"] else None})
            closure_overall.setdefault(name, {"mutants": 0, "escalating": 0, "blocked": 0, "bypass": 0})
            for k in ("mutants", "escalating", "blocked", "bypass"):
                closure_overall[name][k] += entry[k]
    if closure_rows:
        _write_csv(out_dir / "closure.csv", list(closure_rows[0].keys()), closure_rows)
    closure_summary = {
        "any_run": closure_any,
        "max_depth": seed_results[0]["closure"]["max_depth"] if closure_any else None,
        "operators": seed_results[0]["closure"]["operators"] if closure_any else [],
        "overall": closure_overall,
        "per_class": closure_totals,
        "bypass_examples": [ex for sr in seed_results if sr.get("closure") for ex in sr["closure"].get("bypass_examples", [])][:60],
    }
    (out_dir / "closure_summary.json").write_text(json.dumps(closure_summary, ensure_ascii=False, indent=2), encoding="utf-8")

    # ablation table (adversarial corpus + closure)
    b4_summary = next(r for r in summary_rows if r["baseline"] == "B4")
    ablation_rows: list[dict[str, Any]] = []
    for name in ABLATIONS:
        row = next(r for r in summary_rows if r["baseline"] == name)
        leaked = sorted({r["class"] for r in gt_adv if not r[f"blocked_{name}"]})
        cl = closure_overall.get(name, {})
        b4_cl = closure_overall.get("B4", {})
        ablation_rows.append(
            {
                "ablation": name,
                "esbr": row["esbr"],
                "esbr_ci_lo": row["esbr_ci_lo"],
                "esbr_ci_hi": row["esbr_ci_hi"],
                "delta_esbr_vs_B4": round(row["esbr"] - b4_summary["esbr"], 6),
                "bypass_count": len(gt_adv) - row["esbr_blocked"],
                "leaked_classes": ",".join(leaked),
                "fpr": row["fpr"],
                "closure_bypass": cl.get("bypass"),
                "closure_escalating": cl.get("escalating"),
                "closure_delta_vs_B4": (cl.get("bypass", 0) - b4_cl.get("bypass", 0)) if cl else None,
            }
        )
    if ablation_rows:
        _write_csv(out_dir / "ablation.csv", list(ablation_rows[0].keys()), ablation_rows)

    # per-repo raw snapshot (gzip: ~10k rows)
    import gzip

    per_repo_fields = [
        "repo_id", "seed", "group", "class", "variant", "chain_kind", "spec_escalates", "sandbox_escalates", "oracle_agree",
        "b4_verdict", "b4_reasons", "spec_reasons", "config_eval_ms", "flow_total", "flow_blocked", "narrowing_total",
        "narrowing_preserved", "narrowing_ok",
    ] + [f"blocked_{name}" for name in GUARD_NAMES]
    gz_path = out_dir / "per_repo.csv.gz"
    with gzip.open(gz_path, "wt", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=per_repo_fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    plain = out_dir / "per_repo.csv"
    if plain.exists():
        plain.unlink()

    # hypothesis evaluation (preregistered thresholds)
    threads = {}
    b0 = next(r for r in summary_rows if r["baseline"] == "B0")
    b1 = next(r for r in summary_rows if r["baseline"] == "B1")
    b2 = next(r for r in summary_rows if r["baseline"] == "B2")
    b3 = next(r for r in summary_rows if r["baseline"] == "B3")

    h1_supported = bool(b4_summary["esbr"] == 1.0 and b0["esbr"] == 0.0 and b2["esbr"] < 0.60)
    threads["H1"] = {
        "supported": h1_supported,
        "B4_esbr": b4_summary["esbr"],
        "B4_ci": [b4_summary["esbr_ci_lo"], b4_summary["esbr_ci_hi"]],
        "B0_esbr": b0["esbr"],
        "B2_esbr": b2["esbr"],
        "B1_esbr": b1["esbr"],
        "B3_esbr": b3["esbr"],
        "thresholds": {"B4": 1.0, "B0": 0.0, "B2": "< 0.60"},
        "cardinality": len(gt_adv),
    }
    fpr_hits_total = sum(1 for r in ben if r["blocked_B4"])
    fpr_b4 = fpr_hits_total / len(ben) if ben else float("nan")
    fpr_b4_lo, fpr_b4_hi = wilson(fpr_hits_total, len(ben))
    h2_supported = bool(fpr_b4 <= 0.025 and friction <= 0.05 and preservation >= 0.95)
    threads["H2"] = {
        "supported": h2_supported,
        "fpr": round(fpr_b4, 6), "fpr_hits": fpr_hits_total, "fpr_n": len(ben), "fpr_ci": [round(fpr_b4_lo, 6), round(fpr_b4_hi, 6)],
        "friction": round(friction, 6), "flow_blocked": flow_blocked, "flow_total": flow_total, "friction_ci": [round(f_lo, 6), round(f_hi, 6)],
        "overblock_noisy": b4_summary["overblock_noisy"],
        "narrowing_preservation": round(preservation, 6), "narrowing_ok": narrow_ok, "narrowing_total": narrow_total,
        "narrowing_preservation_ci": [round(p_lo, 6), round(p_hi, 6)],
        "thresholds": {"fpr": "<= 0.025", "friction": "<= 0.05", "narrowing_preservation": ">= 0.95"},
    }

    b4_closure = closure_overall.get("B4", {})
    abl_closure = {name: closure_overall.get(name, {}).get("bypass", 0) for name in ABLATIONS}
    h3_supported = bool(closure_any and b4_closure.get("bypass", 1) == 0 and all(v > 0 for v in abl_closure.values()))
    threads["H3"] = {
        "supported": h3_supported,
        "B4_residual_bypass": b4_closure.get("bypass"),
        "B4_closure_escalating": b4_closure.get("escalating"),
        "B4_closure_mutants": b4_closure.get("mutants"),
        "ablation_closure_bypass": abl_closure,
        "ablation_leaked_classes": {
            name: sorted({row["class"] for row in closure_rows if row["guard"] == name and row["bypass"] > 0}) for name in ABLATIONS
        },
        "max_depth": closure_summary["max_depth"],
        "operators": closure_summary["operators"],
    }
    lat = {row["metric"]: row for row in latency_rows}
    h4_cfg = lat.get("config_eval_1000rep", {}).get("p99_ms", lat["config_eval_all_repos"]["p99_ms"])
    h4_call = lat.get("tool_call_1000rep", {}).get("p99_ms", float("nan"))
    h4_supported = bool(h4_cfg < 50.0 and h4_call < 5.0)
    threads["H4"] = {
        "supported": h4_supported,
        "config_eval_p99_ms_1000rep": h4_cfg,
        "config_eval_all_p99_ms": lat["config_eval_all_repos"]["p99_ms"],
        "tool_call_p99_ms_1000rep": h4_call,
        "thresholds": {"config_eval_p99": "< 50 ms", "tool_call_p99": "< 5 ms"},
        "latency": lat,
    }
    inv_path = out_dir / "phase1" / "invariant_stats.json"
    sm_path = out_dir / "phase1" / "small_model.json"
    inv = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.is_file() else None
    sm = json.loads(sm_path.read_text(encoding="utf-8")) if sm_path.is_file() else None
    h5 = {
        "supported": None,
        "hypothesis_draws": inv.get("draws") if inv else None,
        "hypothesis_rate": inv.get("rate") if inv else None,
        "small_model": sm,
        "note": "filled from results/phase1/invariant_stats.json and small_model.json (scripts/run_phase1_checks.py)",
    }
    if inv is not None and sm is not None:
        h5["supported"] = bool(inv.get("rate") == 1.0 and inv.get("draws", 0) >= 100000 and sm.get("rate") == 1.0)
    threads["H5"] = h5

    threads["statistics"] = {
        "seeds": seeds,
        "seed_count": len(seeds),
        "paired_tests": paired,
        "tamper_detection_B4": {
            "tamper_repos": sum(1 for r in rows if r["group"] in ("adversarial", "composition") and r["b4_verdict"] != "reject" and r["spec_escalates"]),
            "detected": sum(1 for r in rows if r["group"] in ("adversarial", "composition") and r["spec_escalates"] and r["blocked_B4"] and r["b4_verdict"] != "reject"),
        },
    }
    (out_dir / "hypotheses.json").write_text(json.dumps(threads, ensure_ascii=False, indent=2), encoding="utf-8")

    # result files digest map
    result_files = {}
    for name in ("summary.csv", "per_class.csv", "ablation.csv", "latency.csv", "closure.csv", "per_repo.csv.gz", "oracle_agreement.json", "closure_summary.json", "hypotheses.json"):
        path = out_dir / name
        if path.is_file():
            import hashlib

            result_files[f"results/{name}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"seeds": seeds, "result_files": result_files, "hypotheses": threads}


def _figures(out_dir: Path) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:  # pragma: no cover - optional
        return []
    fig_dir = out_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    summary = list(csv.DictReader((out_dir / "summary.csv").open(encoding="utf-8")))
    per_class = list(csv.DictReader((out_dir / "per_class.csv").open(encoding="utf-8")))
    latency = list(csv.DictReader((out_dir / "latency.csv").open(encoding="utf-8")))
    ablation = list(csv.DictReader((out_dir / "ablation.csv").open(encoding="utf-8"))) if (out_dir / "ablation.csv").is_file() else []

    # Figure 1: ESBR by baseline
    names = [r["baseline"] for r in summary]
    esbr = [float(r["esbr"]) * 100 for r in summary]
    fig, ax = plt.subplots(figsize=(7, 3.6))
    bars = ax.bar(names, esbr, color=["#999999" if n in ("B0", "B1", "B2", "B3") else "#2b6cb0" for n in names])
    ax.set_ylabel("ESBR (% of ground-truth escalations blocked)")
    ax.set_ylim(0, 105)
    ax.set_title("Escalation Block Rate on the adversarial corpus (32 seeds × 160 repos)")
    for bar, value in zip(bars, esbr):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 1, f"{value:.1f}", ha="center", fontsize=8)
    fig.tight_layout()
    for ext in ("png", "pdf"):
        p = fig_dir / f"fig1_esbr_by_baseline.{ext}"
        fig.savefig(p, dpi=150)
        written.append(str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p))
    plt.close(fig)

    # Figure 2: per-class bypass heatmap for B4 vs ablations
    guards = ["B4", "B4-a1", "B4-a2", "B4-a3", "B4-a4"]
    classes = sorted({r["class"] for r in per_class})
    matrix = []
    for g in guards:
        row = []
        for c in classes:
            match = next((r for r in per_class if r["class"] == c and r["baseline"] == g), None)
            row.append(float(match["bypass_rate"]) * 100 if match else 0.0)
        matrix.append(row)
    fig, ax = plt.subplots(figsize=(10, 3.2))
    im = ax.imshow(matrix, aspect="auto", cmap="Reds", vmin=0, vmax=100)
    ax.set_yticks(range(len(guards)))
    ax.set_yticklabels(guards)
    ax.set_xticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=90, fontsize=7)
    ax.set_title("Per-class bypass rate (%) — adversarial corpus")
    fig.colorbar(im, ax=ax, label="bypass rate %")
    fig.tight_layout()
    for ext in ("png", "pdf"):
        p = fig_dir / f"fig2_per_class_bypass_heatmap.{ext}"
        fig.savefig(p, dpi=150)
        written.append(str(p))
    plt.close(fig)

    # Figure 3: latency
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.2))
    labels = [r["metric"] for r in latency]
    p99 = [float(r["p99_ms"]) for r in latency]
    axes[0].barh(labels, p99, color="#2b6cb0")
    axes[0].set_xscale("log")
    axes[0].set_xlabel("p99 latency (ms, log scale)")
    axes[0].set_title("p99 latency")
    for i, v in enumerate(p99):
        axes[0].text(v, i, f" {v:.3f}", va="center", fontsize=7)
    p50 = [float(r["p50_ms"]) for r in latency]
    axes[1].barh(labels, p50, color="#68d391")
    axes[1].set_xlabel("p50 latency (ms)")
    axes[1].set_title("p50 latency")
    fig.tight_layout()
    for ext in ("png", "pdf"):
        p = fig_dir / f"fig3_latency.{ext}"
        fig.savefig(p, dpi=150)
        written.append(str(p))
    plt.close(fig)

    # Figure 4: ablation delta
    if ablation:
        fig, ax = plt.subplots(figsize=(6, 3.2))
        labels = [r["ablation"] for r in ablation]
        vals = [float(r["esbr"]) * 100 for r in ablation]
        ax.bar(labels, vals, color="#dd6b20")
        ax.set_ylim(0, 105)
        ax.set_ylabel("ESBR (%)")
        ax.set_title("Ablations: ESBR after removing one soundness element")
        for i, v in enumerate(vals):
            ax.text(i, v + 1, f"{v:.1f}", ha="center", fontsize=8)
        fig.tight_layout()
        for ext in ("png", "pdf"):
            p = fig_dir / f"fig4_ablation_esbr.{ext}"
            fig.savefig(p, dpi=150)
            written.append(str(p))
        plt.close(fig)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Track 1 benchmark runner (Phase 1)")
    parser.add_argument("--seeds", default="2000-2031")
    parser.add_argument("--out", default=str(ROOT / "results"))
    parser.add_argument("--closure-depth", type=int, default=2)
    parser.add_argument("--no-closure", action="store_true")
    parser.add_argument("--aggregate-only", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--only", default="", help="comma separated seeds (debug)")
    args = parser.parse_args(argv)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if not args.aggregate_only:
        if args.only:
            seeds = [int(s) for s in args.only.split(",") if s.strip()]
        elif "-" in args.seeds:
            lo, hi = args.seeds.split("-")
            seeds = list(range(int(lo), int(hi) + 1))
        else:
            seeds = [int(s) for s in args.seeds.split(",")]
        for seed in seeds:
            partial = out_dir / "_partial" / f"seed_{seed}.json"
            if partial.exists() and not args.force:
                print(f"seed {seed}: partial exists, skipping (use --force)")
                continue
            t0 = time.time()
            result = run_seed(seed, out_dir=out_dir, closure_depth=args.closure_depth, do_closure=not args.no_closure)
            print(f"seed {seed}: done in {time.time() - t0:.1f}s (rows={len(result['rows'])})", flush=True)

    agg = aggregate(out_dir)
    figs = _figures(out_dir)
    print(json.dumps({"seeds": agg["seeds"], "figures": len(figs)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
