#!/usr/bin/env python3
"""Figures for the R1b wild audit and the R1 vs R1b comparison.

Reads only results/r1/ and results/r1b/ tables; writes to results/r1b/figures/.

  R1b_Figure_1_verdicts_and_classes.png   R1b verdicts + observed B classes
  R1b_Figure_2_coverage_and_precision.png R1b registry coverage + precision
  R1b_Figure_3_r1_vs_r1b_comparison.png  pre/post comparison (3 panels)
"""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OUT = Path("results/r1b")
R1 = Path("results/r1")
FIG = OUT / "figures"
FIG.mkdir(parents=True, exist_ok=True)


def fig1() -> None:
    rows = list(csv.DictReader(open(OUT / "wild_audit_per_repo.csv", newline="", encoding="utf-8")))
    n_all = len(rows)
    c_all = Counter(r["verdict_moderate"] for r in rows)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.8), gridspec_kw={"width_ratios": [1, 1.35]}, constrained_layout=True)
    groups = [("All bundles\n(n=4,738)", c_all, n_all)]
    colors = {"admit": "#9e9e9e", "rewrite": "#e69f00", "reject": "#d55e00"}
    labels = {"admit": "Admit", "rewrite": "Rewrite", "reject": "Reject"}
    for i, (name, c, n) in enumerate(groups):
        left = 0
        for v in ("admit", "rewrite", "reject"):
            share = 100.0 * c[v] / n
            ax1.barh(i, share, left=left, color=colors[v], edgecolor="white", label=labels[v] if i == 0 else None)
            if v == "admit":
                ax1.text(left + share / 2, i, f"Admit\n{share:.1f}%", ha="center", va="center", fontsize=8.5)
            left += share
        ax1.text(101.5, i - 0.15, f"Rewrite {100*c['rewrite']/n:.1f}%", fontsize=7.5, va="center", ha="left", color="#b36b00")
        ax1.text(101.5, i + 0.15, f"Reject {100*c['reject']/n:.1f}%", fontsize=7.5, va="center", ha="left", color="#a33f00")
    ax1.set_yticks(range(len(groups)), [g[0] for g in groups])
    ax1.invert_yaxis()
    ax1.set_xlim(0, 140)
    ax1.set_xticks([0, 20, 40, 60, 80, 100])
    ax1.set_xlabel("share of bundles (%)")
    ax1.set_title("(a) narrowgate R1b verdicts, Galster v1.0.0 (moderate baseline)", fontsize=10)

    cls = defaultdict(Counter)
    for r in rows:
        v = r["verdict_moderate"]
        for c in r["b_classes"].split(";"):
            if c:
                cls[c][v] += 1
    order = sorted(cls, key=lambda c: sum(cls[c].values()), reverse=True)
    names = {
        "B09": "B09 allow-list union", "B13": "B13 unknown key (R6)", "B16": "B16 skill/agent/command pre-approval",
        "B12": "B12 MCP server / remote", "B03": "B03 hooks", "B11": "B11 unpinned MCP / exec key",
        "B14": "B14 parser-dialect ambiguity", "B08": "B08 env", "B02": "B02 MCP auto-approval",
        "B01": "B01 mode/auto-approve key", "B06": "B06 symlink", "B05": "B05 nested config",
    }
    y = range(len(order))
    rew = [cls[c].get("rewrite", 0) for c in order]
    rej = [cls[c].get("reject", 0) for c in order]
    ax2.barh(list(y), rew, color=colors["rewrite"], label="Rewrite")
    ax2.barh(list(y), rej, left=rew, color=colors["reject"], label="Reject")
    ax2.set_yticks(list(y), [names.get(c, c) for c in order], fontsize=8)
    ax2.invert_yaxis()
    ax2.set_xlabel("repositories (a repository can show several classes)")
    ax2.set_title("(b) bypass classes observed in the wild (gate decisions -> B01-B20)", fontsize=10)
    ax2.legend(fontsize=8, loc="lower right")
    for i, c in enumerate(order):
        ax2.text(rew[i] + rej[i] + 4, i, str(rew[i] + rej[i]), va="center", fontsize=8)
    fig.savefig(FIG / "R1b_Figure_1_verdicts_and_classes.png", dpi=200)
    plt.close(fig)


def fig2() -> None:
    cov = json.load(open(OUT / "artifact_coverage_summary.json", encoding="utf-8"))
    fams = cov["coverage_by_path_family"]
    keep = [f for f in fams if fams[f]["files"] >= 80]
    keep.sort(key=lambda f: fams[f]["pct_recognized"])
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.0), gridspec_kw={"width_ratios": [1.25, 1]}, constrained_layout=True)
    vals = [fams[f]["pct_recognized"] for f in keep]
    cols = ["#2a7b4f" if v >= 50 else "#b2182b" for v in vals]
    ax1.barh(range(len(keep)), vals, color=cols)
    ax1.set_yticks(range(len(keep)), [f"{f} (n={fams[f]['files']})" for f in keep], fontsize=7.5)
    ax1.set_xlim(0, 100)
    ax1.set_xlabel("files classified by narrowgate's R1b artefact registry (%)", fontsize=8.5)
    ax1.set_title("(a) R1b registry coverage by path family (files >= 80)", fontsize=10)
    for i, v in enumerate(vals):
        ax1.text(v + 1, i, f"{v:.0f}%", va="center", fontsize=7.5)

    pe = json.load(open(OUT / "precision_estimate.json", encoding="utf-8"))
    n_blocked = pe["population_blocked"]["n"]
    items = [
        ("Rewrite (sample)", pe["sample"]["by_stratum"]["rewrite"]),
        ("Reject + widening claim", pe["sample"]["by_stratum"]["reject_with_claim"]),
        ("Reject without claim", pe["sample"]["by_stratum"]["reject_no_claim"]),
        ("All blocked (sample, n=200)", {"precision": pe["sample"]["precision"], "ci95": pe["sample"]["ci95"]}),
        (f"All blocked (full {n_blocked}, rule labels)", {"precision": pe["population_blocked"]["precision"],
                                                           "ci95": pe["population_blocked"]["ci95"]}),
    ]
    ys = list(range(len(items)))
    ax2.barh(ys, [i[1]["precision"] * 100 for i in items], color=["#2a7b4f", "#2a7b4f", "#b2182b", "#2166ac", "#2166ac"])
    for i, (name, v) in enumerate(items):
        lo, hi = v["ci95"]
        ax2.errorbar(v["precision"] * 100, i, xerr=[[v["precision"] * 100 - lo * 100], [hi * 100 - v["precision"] * 100]],
                     fmt="none", ecolor="black", capsize=3, lw=1)
        ax2.text(min(hi * 100 + 1.5, 103), i, f"{v['precision']*100:.1f}%", va="center", fontsize=8)
    ax2.set_yticks(ys, [i[0] for i in items], fontsize=8)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 118)
    ax2.set_xlabel("precision of blocked verdicts (%, Wilson 95% CI)", fontsize=8.5)
    ax2.set_title("(b) adjudicated precision of blocked verdicts (R1b)", fontsize=10)
    fig.savefig(FIG / "R1b_Figure_2_coverage_and_precision.png", dpi=200)
    plt.close(fig)


def fig3() -> None:
    comp = json.load(open(OUT / "r1_vs_r1b_comparison.json", encoding="utf-8"))
    m = {row["metric"]: row for row in comp["metrics"]}
    fig, axes = plt.subplots(1, 3, figsize=(15.0, 4.4), constrained_layout=True)

    # (a) verdict shares R1 vs R1b
    ax = axes[0]
    cats = ["admit_pct", "rewrite_pct", "reject_pct"]
    labels = ["Admit", "Rewrite", "Reject"]
    colors = ["#9e9e9e", "#e69f00", "#d55e00"]
    r1v = [m["verdict_admit_pct"]["r1"], m["verdict_rewrite_pct"]["r1"], m["verdict_reject_pct"]["r1"]]
    r1bv = [m["verdict_admit_pct"]["r1b"], m["verdict_rewrite_pct"]["r1b"], m["verdict_reject_pct"]["r1b"]]
    x = range(len(cats))
    w = 0.36
    ax.bar([i - w / 2 for i in x], r1v, width=w, color=colors, alpha=0.55, label="R1 (Phase 1 params)")
    ax.bar([i + w / 2 for i in x], r1bv, width=w, color=colors, alpha=1.0, label="R1b (refined params)")
    for i, (a, b) in enumerate(zip(r1v, r1bv)):
        ax.text(i - w / 2, a + 1, f"{a:.1f}", ha="center", fontsize=7.5)
        ax.text(i + w / 2, b + 1, f"{b:.1f}", ha="center", fontsize=7.5)
    ax.set_xticks(list(x), labels)
    ax.set_ylim(0, 100)
    ax.set_ylabel("share of 4,738 bundles (%)")
    ax.set_title("(a) verdict distribution", fontsize=10)
    ax.legend(fontsize=7)

    # (b) FP and precision
    ax = axes[1]
    metrics = [
        ("blocked FP (count)", m["blocked_population_FP_total"]["r1"], m["blocked_population_FP_total"]["r1b"], "count"),
        ("blocked precision (%)", m["blocked_population_precision_pct"]["r1"], m["blocked_population_precision_pct"]["r1b"], "pct"),
        ("sample precision (%)", m["sample_precision_pct"]["r1"], m["sample_precision_pct"]["r1b"], "pct"),
    ]
    names = [x[0] for x in metrics]
    ax.barh([0], [metrics[0][1]], color="#9e9e9e", alpha=0.55, height=0.35)
    ax.barh([0], [metrics[0][2]], color="#2a7b4f", height=0.35)
    ax.text(metrics[0][1] + 1, 0, f"{metrics[0][1]} → {metrics[0][2]}", va="center", fontsize=8)
    ax.barh([1], [metrics[1][1]], color="#9e9e9e", alpha=0.55, height=0.35)
    ax.barh([1], [metrics[1][2]], color="#2166ac", height=0.35)
    ax.text(metrics[1][1] + 1, 1, f"{metrics[1][1]:.1f} → {metrics[1][2]:.1f}", va="center", fontsize=8)
    ax.barh([2], [metrics[2][1]], color="#9e9e9e", alpha=0.55, height=0.35)
    ax.barh([2], [metrics[2][2]], color="#2166ac", height=0.35)
    ax.text(metrics[2][1] + 1, 2, f"{metrics[2][1]:.1f} → {metrics[2][2]:.1f}", va="center", fontsize=8)
    ax.set_yticks([0, 1, 2], names, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_title("(b) false positives and precision", fontsize=10)

    # (c) registry coverage / misses
    ax = axes[2]
    vals = [
        ("unclassified files (%)", m["registry_unrecognized_pct"]["r1"], m["registry_unrecognized_pct"]["r1b"], 100.0),
        ("miss candidates admitted (n)", m["miss_candidates_admitted"]["r1"], m["miss_candidates_admitted"]["r1b"], 100.0),
        ("blocked bundles (n)", m["blocked_total"]["r1"], m["blocked_total"]["r1b"], 700.0),
    ]
    y = range(len(vals))
    for i, (name, a, b, top) in enumerate(vals):
        ax.barh(i, a / top * 100, color="#9e9e9e", alpha=0.55, height=0.35)
        ax.barh(i, b / top * 100, color="#2a7b4f", height=0.35)
        ax.text(max(a, b) / top * 100 + 2, i, f"{a:g} → {b:g} ({name.split(' (')[0]})", va="center", fontsize=7.5)
    ax.set_yticks(list(y), [v[0] for v in vals], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlim(0, 175)
    ax.set_title("(c) registry coverage, misses, blocked bundles", fontsize=10)

    fig.savefig(FIG / "R1b_Figure_3_r1_vs_r1b_comparison.png", dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    fig1()
    fig2()
    fig3()
    print("figures written to", FIG)
