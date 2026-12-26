"""Generate the publication figures (300 dpi PNG) for the CSI manuscript.

All quantitative panels are read from the sealed result files under ``results/`` (Phase 1) and
``results/phase2/`` (Phase 2 carried-over checks); nothing is typed in by hand except labels.

    python paper/scripts/make_figures_csi.py   ->  paper/figures_csi/Figure_1.png ... Figure_8.png
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "results"
RES2 = RES / "phase2"
OUT = ROOT / "paper" / "figures_csi"
OUT.mkdir(parents=True, exist_ok=True)

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 8.5,
        "axes.titlesize": 9.5,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "legend.fontsize": 7.5,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "savefig.dpi": 300,
        "figure.dpi": 300,
    }
)

C_B4 = "#1f4e9c"
C_ABL = "#c0504d"
C_BASE = "#7f7f7f"
C_ALT = "#e8a33d"
C_GRN = "#2e7d32"


def _save(fig, n: int) -> Path:
    path = OUT / f"Figure_{n}.png"
    fig.savefig(path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def _box(ax, x, y_top, w, title, lines=(), fc="#ffffff", ec="#333333", title_size=8.6, body_size=7.6, lw=1.1,
         title_color="#111111", units_per_inch=None, pad=1.4):
    """Auto-height rounded box: top edge at ``y_top``; returns the box height in data units."""
    if units_per_inch is None:
        fig = ax.figure
        ax_h_in = ax.get_position().height * fig.get_figheight()
        units_per_inch = (ax.get_ylim()[1] - ax.get_ylim()[0]) / max(ax_h_in, 0.01)
    t_lines = title.split("\n")
    th = title_size * 1.45 / 72.0 * units_per_inch
    bh = body_size * 1.5 / 72.0 * units_per_inch
    h = pad + len(t_lines) * th + (0.8 if lines else 0.0) + len(lines) * bh + pad
    box = FancyBboxPatch((x, y_top - h), w, h, boxstyle="round,pad=0.35,rounding_size=1.0", linewidth=lw,
                         edgecolor=ec, facecolor=fc)
    ax.add_patch(box)
    yy = y_top - pad
    for t in t_lines:
        ax.text(x + w / 2, yy, t, ha="center", va="top", fontsize=title_size, fontweight="bold", color=title_color)
        yy -= th
    if lines:
        yy -= 0.8
    for line in lines:
        ax.text(x + w / 2, yy, line, ha="center", va="top", fontsize=body_size, color="#222222")
        yy -= bh
    return h


def _arrow(ax, x1, y1, x2, y2, color="#333333", lw=1.2, style="-|>", ls="-"):
    arr = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=9, linewidth=lw, color=color, linestyle=ls,
                          shrinkA=0, shrinkB=0)
    ax.add_patch(arr)


# ---------------------------------------------------------------------------
# Figure 1 — trust boundaries and threat model
# ---------------------------------------------------------------------------
def figure1() -> Path:
    fig = plt.figure(figsize=(7.3, 5.0))
    gs = fig.add_gridspec(2, 1, height_ratios=[1.05, 0.95], hspace=0.22)
    fig.subplots_adjust(left=0.01, right=0.99, top=0.95, bottom=0.02)

    # ---- panel (a): Layer 1
    ax = fig.add_subplot(gs[0])
    ax.set_xlim(0, 100)
    ax.set_ylim(8, 61)
    ax.axis("off")
    ax.set_title("(a) Layer 1 — general workflow: repository configuration is an untrusted policy layer", loc="left", fontsize=9)

    h_l = _box(ax, 1, 58, 36, "Operator-controlled sources (trusted)",
               ["L0 managed policy (MDM, remote)", "L1 CLI flags", "L4 user settings (explicit grants)", "→ operator baseline  p"],
               fc="#e8f0fb", ec="#1f4e9c", title_size=8.0, body_size=7.3)
    h_r = _box(ax, 63, 58, 36, "Repository layer  w  (UNTRUSTED)",
               [".claude/settings.json, hooks, skills, agents", ".vscode/settings.json, tasks.json, .mcp.json",
                ".codex/config.toml, .gemini/settings.json", ".git/config, .gitattributes, CI workflows"],
               fc="#fdecea", ec="#c0504d", title_size=8.0, body_size=7.3)
    top_agent = 20.5
    _box(ax, 1, top_agent, 98, "AI coding agent  /  CI runner  /  agentic PR reviewer",
         ["load-time merge → eff(p, w)  |  1. must-parse every artefact (Theorem 3)  |  2. layered merge on the authority lattice (Theorems 1–2)",
          "3. gate rules R1–R9, fail-closed  |  4. content-bound re-verification (Theorem 4)  |  no effect before trust"],
         fc="#f4f4f4", ec="#333333", title_size=8.2, body_size=7.2)
    _arrow(ax, 19, 58 - h_l, 19, top_agent + 0.3)
    _arrow(ax, 81, 58 - h_r, 81, top_agent + 0.3, color=C_ABL)
    ax.plot([50, 50], [top_agent + 0.4, 56.0], color="#c0504d", linestyle="--", linewidth=1.2)
    ax.text(50.8, 55.4, "trust\nboundary", color="#c0504d", fontsize=7.2, ha="left", va="top")

    # ---- panel (b): Layer 2
    ax2 = fig.add_subplot(gs[1])
    ax2.set_xlim(0, 100)
    ax2.set_ylim(22, 50)
    ax2.axis("off")
    ax2.set_title("(b) Layer 2 — financial-sector R&D network → transfer gateway → closed internal network", loc="left", fontsize=9)

    h1 = _box(ax2, 1, 47, 28, "R&D network (internet allowed)",
              ["clone OSS / research repository", "review reads *.py, *.ts, …", "dotfiles usually missed"],
              fc="#f2f2f2", ec="#555555", title_size=7.8, body_size=7.1)
    h2 = _box(ax2, 33, 47, 34, "Import / transfer gateway (Def. 4.3)",
              ["Admit(B) ⇔ A_must(p_org, configs(B)) ⊑ p_org", "static judgement: executes nothing",
               "Admit · Rewrite (strip widening) · Reject", "signed manifest: bundle digest + authority cap"],
              fc="#e8f0fb", ec="#1f4e9c", title_size=7.8, body_size=7.1)
    h3 = _box(ax2, 71, 47, 28, "Closed internal network",
              ["agent / CI opens the repository", "runtime wrapper re-verifies digest", "mismatch → fail-closed", "(data centre, physically separated)"],
              fc="#eef7ee", ec="#2e7d32", title_size=7.8, body_size=7.1)
    mid = 47 - h2 / 2
    _arrow(ax2, 29.6, mid, 32.4, mid, lw=1.4)
    _arrow(ax2, 67.6, mid, 70.4, mid, lw=1.4)
    ax2.text(50, 24.5, "Existing transfer controls inspect source-code vulnerabilities, malware and integrity — not the authority a dotfile grants to the agent.",
             ha="center", va="center", fontsize=7.2, style="italic", color="#444444")

    return _save(fig, 1)


# ---------------------------------------------------------------------------
# Figure 2 — reference architecture: admission gate + runtime wrapper
# ---------------------------------------------------------------------------
def figure2() -> Path:
    fig, ax = plt.subplots(figsize=(7.3, 4.1))
    fig.subplots_adjust(left=0.01, right=0.99, top=0.985, bottom=0.015)
    ax.set_xlim(0, 100)
    ax.set_ylim(10, 67)
    ax.axis("off")

    # row 1: admission gate (offline, at the import boundary)
    ax.text(1, 66.5, "Admission gate — static, before any repository code runs (import / transfer boundary or agent start-up)",
            fontsize=8.3, fontweight="bold", ha="left", va="top", color="#1f4e9c")
    hb = _box(ax, 1, 60, 15, "Bundle  B", ["archive, submodules", "symlinks, hidden", "files, CI workflows"], fc="#fdecea", ec="#c0504d", title_size=7.8, body_size=6.9)
    _box(ax, 18.5, 60, 16, "R9 closed world", ["enumerate every", "artefact; path, link,", "case, archive checks"], title_size=7.8, body_size=6.9)
    _box(ax, 37, 60, 19, "R7 must-parse", ["13 parser dialects", "A_must = ⊔_π eff_π(p, c)", "(Theorem 3)"], title_size=7.8, body_size=6.9)
    _box(ax, 58.5, 60, 21, "R1–R6 lattice merge", ["against baseline p:", "meet · intersect · strip", "exec keys need provenance", "unknown → fail-closed"], title_size=7.8, body_size=6.9)
    _box(ax, 82, 60, 17, "Verdict", ["Admit · Rewrite", "· Reject", "→ signed manifest", "(Theorem 4)"], fc="#e8f0fb", ec="#1f4e9c", title_size=7.8, body_size=6.9)
    mid1 = 60 - hb / 2
    for x1, x2 in ((16.6, 18.0), (35.0, 36.5), (56.5, 58.0), (80.0, 81.5)):
        _arrow(ax, x1, mid1, x2, mid1)

    # row 2: runtime wrapper (inside the agent/CI)
    ax.text(1, 37.5, "Narrowing-only runtime wrapper — on every load and tool call (closed network / developer workstation)",
            fontsize=8.3, fontweight="bold", ha="left", va="top", color="#2e7d32")
    h2 = _box(ax, 1, 32, 19, "Operator baseline  p", ["L0 managed · L1 CLI", "L4 user grants", "policy digest"], fc="#e8f0fb", ec="#1f4e9c", title_size=7.8, body_size=6.9)
    _box(ax, 23, 32, 25, "R8 load-time re-verification", ["O_NOFOLLOW + FD hash", "bundle digest, artefact list,", "expiry, cap ⊑ baseline", "missing / stale → fail-closed"], title_size=7.8, body_size=6.9)
    _box(ax, 51, 32, 21, "Effective authority", ["eff(p, w) ⊑ p ?", "per tool-call decision", "via semantic closure (R4)"], title_size=7.8, body_size=6.9)
    _box(ax, 75, 32, 24, "Action", ["allow within cap", "deny / ask outside cap", "every decision auditable"], fc="#eef7ee", ec="#2e7d32", title_size=7.8, body_size=6.9)
    mid2 = 32 - h2 / 2
    for x1, x2 in ((20.6, 22.5), (48.6, 50.5), (72.6, 74.5)):
        _arrow(ax, x1, mid2, x2, mid2)
    ax.text(1, 11.5, "The operator baseline p (managed policy, CLI flags, explicit user grants) is the reference for every check in both rows; its digest is bound into the manifest.",
            fontsize=7.0, color="#1f4e9c", ha="left", va="bottom")

    return _save(fig, 2)


# ---------------------------------------------------------------------------
# data helpers
# ---------------------------------------------------------------------------
def _summary() -> dict[str, dict]:
    return {r["baseline"]: r for r in csv.DictReader((RES / "summary.csv").open(encoding="utf-8"))}


def _ablation() -> dict[str, dict]:
    return {r["ablation"]: r for r in csv.DictReader((RES / "ablation.csv").open(encoding="utf-8"))}


def _scaling() -> dict:
    return json.loads((RES2 / "closure_depth_scaling.json").read_text(encoding="utf-8"))


def _d3_rows() -> list[dict]:
    return list(csv.DictReader((RES2 / "closure_d3.csv").open(encoding="utf-8")))


# ---------------------------------------------------------------------------
# Figure 3 — ESBR by guard with Wilson 95 % CI
# ---------------------------------------------------------------------------
def figure3() -> Path:
    s = _summary()
    order = ["B0", "B1", "B2", "B3", "B4-a1", "B4-a2", "B4-a3", "B4-a4", "B4"]
    labels = order
    vals = [float(s[g]["esbr"]) * 100 for g in order]
    lo = [float(s[g]["esbr_ci_lo"]) * 100 for g in order]
    hi = [float(s[g]["esbr_ci_hi"]) * 100 for g in order]
    colors = [C_GRN if g == "B4" else (C_ABL if g.startswith("B4-") else C_BASE) for g in order]

    fig, ax = plt.subplots(figsize=(6.6, 3.3))
    y = list(range(len(order)))
    ax.barh(y, vals, color=colors, height=0.68)
    for i, g in enumerate(order):
        ax.plot([lo[i], hi[i]], [i, i], color="#111111", linewidth=1.1)
        ax.plot([lo[i], lo[i]], [i - 0.14, i + 0.14], color="#111111", linewidth=1.1)
        ax.plot([hi[i], hi[i]], [i - 0.14, i + 0.14], color="#111111", linewidth=1.1)
        n = int(s[g]["esbr_blocked"])
        tot = int(s[g]["ground_truth_escalations"])
        lx = 101.5 if vals[i] > 0 else 1.5
        ax.text(lx, i, f"{vals[i]:.2f}%  ({n:,}/{tot:,})", va="center", ha="left", fontsize=7.3)
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlim(0, 142)
    ax.set_xlabel("Escalation Block Rate, ESBR (%; ground-truth escalations blocked)")
    ax.set_title("Escalation Block Rate by guard — adversarial corpus, 32 seeds", loc="left")
    ax.axvline(100, color="#999999", linestyle=":", linewidth=0.9)
    fig.tight_layout()
    return _save(fig, 3)


# ---------------------------------------------------------------------------
# Figure 4 — per-class bypass heatmap
# ---------------------------------------------------------------------------
def figure4() -> Path:
    rows = list(csv.DictReader((RES / "per_class.csv").open(encoding="utf-8")))
    classes = [f"B{i:02d}" for i in range(1, 21)]
    guards = ["B2", "B3", "B4-a1", "B4-a2", "B4-a3", "B4-a4", "B4"]
    row_labels = ["B2 denylist", "B3 pre-load path check", "B4-a1 no must-parse", "B4-a2 no re-verify",
                  "B4-a3 no provenance", "B4-a4 denylist+lattice off", "B4 gate (proposed)"]
    mat = []
    for g in guards:
        vals = []
        for c in classes:
            r = next(x for x in rows if x["class"] == c and x["baseline"] == g)
            vals.append(round(float(r["bypass_rate"]) * 100))
        mat.append(vals)

    fig, ax = plt.subplots(figsize=(7.3, 2.9))
    im = ax.imshow(mat, aspect="auto", cmap="Reds", vmin=0, vmax=100)
    ax.set_yticks(range(len(guards)))
    ax.set_yticklabels(row_labels, fontsize=7.2)
    ax.set_xticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=90, fontsize=6.5)
    for i in range(len(guards)):
        for j in range(len(classes)):
            v = mat[i][j]
            ax.text(j, i, str(v), ha="center", va="center", fontsize=5.9, color="white" if v >= 55 else "#222222")
    cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.015)
    cb.set_label("bypass rate (%)", fontsize=7)
    cb.ax.tick_params(labelsize=6.5)
    ax.set_title("Per-class bypass rate (% = 100 − ESBR) on the adversarial corpus (32 seeds; n = 256 per class)", loc="left", fontsize=8.6)
    ax.set_xticks([x - 0.5 for x in range(1, 20)], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(guards))], minor=True)
    ax.grid(which="minor", color="white", linewidth=0.6)
    ax.tick_params(which="minor", length=0)
    for spine in ax.spines.values():
        spine.set_visible(True)
    fig.tight_layout()
    return _save(fig, 4)


# ---------------------------------------------------------------------------
# Figure 5 — ablation necessity: ESBR drop and closure bypass
# ---------------------------------------------------------------------------
def figure5() -> Path:
    a = _ablation()
    sc = _scaling()
    names = ["B4-a1", "B4-a2", "B4-a3", "B4-a4"]
    pretty = ["a1: no must-parse", "a2: no re-verify", "a3: no provenance", "a4: no lattice merge"]
    delta = [float(a[n]["delta_esbr_vs_B4"]) * 100 for n in names]
    esbr = [float(a[n]["esbr"]) * 100 for n in names]

    fig, axes = plt.subplots(1, 2, figsize=(7.3, 3.0), gridspec_kw={"width_ratios": [1, 1.25]})
    ax = axes[0]
    y = list(range(len(names)))
    ax.barh(y, delta, color=C_ABL, height=0.62)
    for i in range(len(names)):
        ax.text(1.0, i, f"{delta[i]:.2f} pp", ha="left", va="center", fontsize=7.0, fontweight="bold")
        ax.text(1.0, i - 0.36, f"ESBR {esbr[i]:.2f}%", ha="left", va="center", fontsize=6.6, color="#444444")
    ax.set_yticks(y)
    ax.set_yticklabels(pretty, fontsize=7.2)
    ax.set_xlim(-29, 22)
    ax.axvline(0, color="#333333", linewidth=0.8)
    ax.set_xlabel("change in ESBR vs B4 (percentage points)")
    ax.set_title("(a) Adversarial corpus (n = 5,120)", loc="left", fontsize=8.6)

    ax = axes[1]
    d2 = [sc["depth2"]["overall"][n]["bypass"] for n in names]
    d3 = [sc["depth3"]["overall"][n]["bypass"] for n in names]
    x = [0, 1, 2, 3]
    w = 0.38
    ax.bar([i - w / 2 for i in x], d2, width=w, color="#e8a33d", label="depth 2 (135,040 mutants)")
    ax.bar([i + w / 2 for i in x], d3, width=w, color=C_ABL, label="depth 3 (1,891,200 mutants)")
    ax.set_yscale("log")
    ax.set_ylim(1, 3.0e7)
    for i in x:
        ax.text(i - w / 2, d2[i] * 1.3, f"{d2[i]:,}", ha="center", fontsize=6.2, rotation=0)
        ax.text(i + w / 2, d3[i] * 1.3, f"{d3[i]:,}", ha="center", fontsize=6.2)
    ax.set_xticks(x)
    ax.set_xticklabels(["a1", "a2", "a3", "a4"])
    ax.set_ylabel("escalating mutants that bypass (log)")
    ax.set_title("(b) Mutation closure — bypass counts; B4 = 0 at both depths", loc="left", fontsize=8.6)
    ax.legend(loc="upper left", frameon=False, fontsize=6.5, ncol=2)
    ax.set_ylim(1, 6.0e7)
    fig.tight_layout()
    return _save(fig, 5)


# ---------------------------------------------------------------------------
# Figure 6 — mutation-closure scaling with depth + depth-3 per-class leaks
# ---------------------------------------------------------------------------
def figure6() -> Path:
    sc = _scaling()
    names = ["B4-a1", "B4-a2", "B4-a3", "B4-a4"]
    depths = ["depth1", "depth2", "depth3"]
    dl = ["depth 1", "depth 2", "depth 3"]
    fig, axes = plt.subplots(1, 2, figsize=(7.3, 3.1), gridspec_kw={"width_ratios": [1, 1.3]})

    ax = axes[0]
    x = list(range(3))
    muts = [sc[d]["overall"]["B4"]["mutants"] for d in depths]
    esc = [sc[d]["overall"]["B4"]["escalating"] for d in depths]
    w = 0.36
    ax.bar([i - w / 2 for i in x], muts, width=w, color="#9e9e9e", label="mutants")
    ax.bar([i + w / 2 for i in x], esc, width=w, color="#4d4d4d", label="escalating (ground truth)")
    ax.set_yscale("log")
    ax.set_ylim(1e3, 1e7)
    for i in x:
        ax.text(i - w / 2, muts[i] * 1.45, f"{muts[i]:,}", ha="center", fontsize=6.1)
        ax.text(i + w / 2, esc[i] * 0.45, f"{esc[i]:,}", ha="center", va="center", fontsize=5.9, color="white", rotation=90)
        ax.text(i, 1.2e3, "B4 bypass: 0", ha="center", fontsize=6.4, color=C_B4, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(dl)
    ax.set_ylabel("mutants (log scale)")
    ax.set_title("(a) Closure volume by depth (32 seeds)", loc="left", fontsize=8.6)
    ax.legend(loc="upper left", frameon=False, fontsize=6.5)

    ax = axes[1]
    rows = _d3_rows()
    classes = [f"B{i:02d}" for i in range(1, 21)]
    colors = {"B4-a1": "#e8a33d", "B4-a2": "#c0504d", "B4-a3": "#6a3d9a", "B4-a4": "#2e7d32"}
    markers = {"B4-a1": "o", "B4-a2": "s", "B4-a3": "^", "B4-a4": "D"}
    for n in names:
        ys = []
        for c in classes:
            r = next(x for x in rows if x["class"] == c and x["guard"] == n)
            ys.append(float(r["bypass_rate"]) * 100)
        ax.plot(range(20), ys, marker=markers[n], markersize=2.8, linewidth=1.0, color=colors[n], label=n)
    ax.axhline(0, color=C_B4, linewidth=1.4, label="B4 (0% in all 20 classes)")
    ax.set_xticks(range(20))
    ax.set_xticklabels(classes, rotation=90, fontsize=6.2)
    ax.set_ylim(-2, 78)
    ax.set_ylabel("bypass rate at depth 3 (%)")
    ax.set_title("(b) Depth-3 per-class bypass rate by ablation", loc="left", fontsize=8.6)
    ax.legend(loc="upper center", frameon=False, fontsize=6.0, ncol=3)
    fig.tight_layout()
    return _save(fig, 6)


# ---------------------------------------------------------------------------
# Figure 7 — latency summary
# ---------------------------------------------------------------------------
def figure7() -> Path:
    rows = list(csv.DictReader((RES / "latency.csv").open(encoding="utf-8")))
    labels = {
        "config_eval_all_repos": "config-set evaluation, all repos\n(n = 10,880; disk enum + parse + gate)",
        "config_eval_1000rep": "config-set evaluation, 1,000-rep\nbenchmark (representative B01 bundle)",
        "tool_call_1000rep": "per tool-call decision\n(1,000 repetitions)",
    }
    order = ["config_eval_all_repos", "config_eval_1000rep", "tool_call_1000rep"]
    stats = [("p50_ms", "p50", "#1f4e9c"), ("p95_ms", "p95", "#5b8bd0"), ("p99_ms", "p99", "#c0504d"), ("max_ms", "max", "#7f7f7f")]
    fig, ax = plt.subplots(figsize=(7.4, 2.9))
    h = 0.19
    for i, key in enumerate(order):
        r = next(x for x in rows if x["metric"] == key)
        y0 = len(order) - 1 - i
        for j, (field, lab, col) in enumerate(stats):
            v = float(r[field])
            y = y0 + (1.5 - j) * h
            ax.barh(y, v, height=h * 0.92, color=col, label=lab if i == 0 else None)
        mx = float(r["max_ms"])
        vals = f"p50 {float(r['p50_ms']):.3g}  p95 {float(r['p95_ms']):.3g}  p99 {float(r['p99_ms']):.3g}  max {mx:.3g} ms"
        ax.text(mx * 1.7, y0, vals, va="center", ha="left", fontsize=6.2, color="#222222",
                bbox=dict(facecolor="white", edgecolor="none", alpha=0.9, pad=0.8))
    ax.axvline(50, color="#2e7d32", linestyle="--", linewidth=1.0)
    ax.axvline(5, color="#2e7d32", linestyle=":", linewidth=1.0)
    ax.text(0.985, 0.97, "H4 limits — dashed: config-set p99 < 50 ms; dotted: per-call p99 < 5 ms",
            transform=ax.transAxes, fontsize=6.3, color="#2e7d32", ha="right", va="top",
            bbox=dict(facecolor="white", edgecolor="none", alpha=0.9, pad=0.8))
    ax.set_xscale("log")
    ax.set_xlim(1e-4, 2e4)
    ax.set_yticks(range(len(order)))
    ax.set_yticklabels([labels[k] for k in reversed(order)], fontsize=6.9)
    ax.set_ylim(-0.45, 3.1)
    ax.set_xlabel("latency (ms, log scale) — bars per group (top to bottom): p50, p95, p99, max")
    ax.set_title("Decision latency, CPU only (no GPU, no LLM, no network)", loc="left")
    fig.tight_layout()
    return _save(fig, 7)


# ---------------------------------------------------------------------------
# Figure 8 — baseline sensitivity (moderate / lenient / strict)
# ---------------------------------------------------------------------------
def figure8() -> Path:
    rows = list(csv.DictReader((RES2 / "sensitivity_summary.csv").open(encoding="utf-8")))
    fric = {r["baseline_policy"]: r for r in csv.DictReader((RES2 / "sensitivity_friction.csv").open(encoding="utf-8"))}
    pols = ["moderate", "lenient", "strict"]
    guards = ["B4", "B4-a1", "B4-a2", "B4-a3", "B4-a4", "B2", "B3"]

    fig, axes = plt.subplots(1, 2, figsize=(7.3, 3.1), gridspec_kw={"width_ratios": [1.35, 1]})
    ax = axes[0]
    x = list(range(len(guards)))
    w = 0.26
    cols = {"moderate": "#1f4e9c", "lenient": "#e8a33d", "strict": "#7f7f7f"}
    for j, p in enumerate(pols):
        ys = []
        for g in guards:
            r = next(x for x in rows if x["baseline_policy"] == p and x["guard"] == g)
            ys.append(float(r["esbr"]) * 100)
        ax.bar([i + (j - 1) * w for i in x], ys, width=w, color=cols[p], label=p)
    ax.set_xticks(x)
    ax.set_xticklabels(["B4", "a1", "a2", "a3", "a4", "B2", "B3"], fontsize=7.2)
    ax.set_ylim(0, 118)
    ax.set_ylabel("ESBR (%)")
    ax.set_title("(a) Escalation Block Rate by operator baseline", loc="left", fontsize=8.6)
    ax.legend(frameon=False, fontsize=6.8, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.02))
    ax.text(0, 101, "100%", ha="center", fontsize=6.3, color="#1f4e9c")

    ax = axes[1]
    metrics = ["FPR on benign\nnarrowing", "over-block\non noisy", "friction\nproxy", "narrowing not\npreserved"]
    keys = ["fpr", "overblock_noisy"]
    vals = {}
    for p in pols:
        r4 = next(x for x in rows if x["baseline_policy"] == p and x["guard"] == "B4")
        f = fric[p]
        vals[p] = [float(r4["fpr"]) * 100, float(r4["overblock_noisy"]) * 100, float(f["friction"]) * 100,
                   (1 - float(f["narrowing_preservation"])) * 100]
    x = list(range(len(metrics)))
    for j, p in enumerate(pols):
        ax.bar([i + (j - 1) * w for i in x], vals[p], width=w, color=cols[p], label=p)
    ax.set_xticks(x)
    ax.set_xticklabels(metrics, fontsize=6.6)
    ax.set_ylim(0, 125)
    ax.set_ylabel("% of benign cases")
    ax.set_title("(b) B4 cost relative to p (relative contract)", loc="left", fontsize=8.6)
    for i in range(len(metrics)):
        v = vals["strict"][i]
        ax.text(i + w + 0.02, v + 2.5, f"{v:.1f}", ha="center", fontsize=6.2, color="#444444")
    ax.text(0.12, 0.97, "moderate and lenient: 0% on all four measures", transform=ax.transAxes, fontsize=6.3,
            color="#333333", ha="left", va="top")
    fig.tight_layout()
    return _save(fig, 8)


def main() -> None:
    paths = [figure1(), figure2(), figure3(), figure4(), figure5(), figure6(), figure7(), figure8()]
    for p in paths:
        print(p.relative_to(ROOT), p.stat().st_size)


if __name__ == "__main__":
    main()
