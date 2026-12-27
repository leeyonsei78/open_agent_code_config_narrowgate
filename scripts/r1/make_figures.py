#!/usr/bin/env python3
"""Figures for the R1 wild audit (drawn only from the result CSVs/JSON in results/r1)."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OUT = Path("results/r1")
FIG = OUT / "figures"
FIG.mkdir(parents=True, exist_ok=True)


def fig1() -> None:
    rows = list(csv.DictReader(open(OUT / "wild_audit_per_repo.csv", newline="", encoding="utf-8")))
    n_all = len(rows)
    with_art = [r for r in rows if int(r["n_artifacts"]) > 0]
    c_all = Counter(r["verdict_moderate"] for r in rows)
    c_art = Counter(r["verdict_moderate"] for r in with_art)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.8), gridspec_kw={"width_ratios": [1, 1.35]}, constrained_layout=True)
    groups = [("All bundles\n(n=4,738)", c_all, n_all), ("With >=1 recognised\nartefact (n=3,676)", c_art, len(with_art))]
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
    ax1.set_title("(a) narrowgate verdicts, Galster v1.0.0 (moderate baseline)", fontsize=10)

    cls = defaultdict(Counter)
    for r in rows:
        v = r["verdict_moderate"]
        for c in r["b_classes"].split(";"):
            if c:
                cls[c][v] += 1
    order = sorted(cls, key=lambda c: sum(cls[c].values()), reverse=True)
    names = {
        "B09": "B09 allow-list union", "B13": "B13 unknown key (R6)", "B16": "B16 skill/agent pre-approval",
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
    fig.savefig(FIG / "R1_Figure_1_verdicts_and_classes.png", dpi=200)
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
    ax1.set_xlabel("files classified by narrowgate's artefact registry (%)", fontsize=8.5)
    ax1.set_title("(a) registry coverage by path family (files >= 80)", fontsize=10)
    for i, v in enumerate(vals):
        ax1.text(v + 1, i, f"{v:.0f}%", va="center", fontsize=7.5)

    pe = json.load(open(OUT / "precision_estimate.json", encoding="utf-8"))
    items = [
        ("Rewrite (sample)", pe["sample"]["by_stratum"]["rewrite"]),
        ("Reject + widening claim", pe["sample"]["by_stratum"]["reject_with_claim"]),
        ("Reject without claim", pe["sample"]["by_stratum"]["reject_no_claim"]),
        ("All blocked (sample, n=200)", {"precision": pe["sample"]["precision"], "ci95": pe["sample"]["ci95"]}),
        ("All blocked (full 616, rule labels)", {"precision": pe["population_blocked"]["precision"],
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
    ax2.set_title("(b) adjudicated precision of blocked verdicts", fontsize=10)
    fig.savefig(FIG / "R1_Figure_2_coverage_and_precision.png", dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    fig1()
    fig2()
    print("figures written to", FIG)
