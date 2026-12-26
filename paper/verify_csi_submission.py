"""Verify the CSI submission package against the sealed result files.

Checks (all must pass, 0 mismatches):
  A. structure: abstract ≤ 250 words (single paragraph), keywords 1–7, highlights 3–5 bullets ≤ 85 chars,
     figures 1..8 cited in order, tables 1..19 cited in order, references numbered by first appearance;
  B. data tables: Tables 12–16 and 18 re-parsed from the manuscript and compared, cell by cell, with
     results/*.csv and results/phase2/*;
  C. headline numbers present verbatim;
  D. forbidden strings absent (case-insensitive; the repository handle leeyonsei78 is masked because the
     public repository URL is mandatory);
  E. docx: counts, 15.5 cm figure widths, 10 pt captions, keepNext/keepLines.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path

from docx import Document
from docx.shared import Cm

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper"
UPLOAD = Path("/workspace/documents/csi-narrowgate-upload-20261227")

errors: list[str] = []
mismatches: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)
    print(("PASS " if cond else "FAIL ") + msg)


def num(s: str) -> float:
    s = s.strip().replace(",", "").replace("%", "").replace("−", "-").replace("–", "-")
    s = re.sub(r"\(.*?\)", "", s).strip()
    m = re.search(r"-?\d+(?:\.\d+)?", s)
    if not m:
        raise ValueError(f"no number in {s!r}")
    return float(m.group(0))


def parse_tables(md: str) -> dict[int, list[list[str]]]:
    lines = md.split("\n")
    tables: dict[int, list[list[str]]] = {}
    i = 0
    while i < len(lines):
        m = re.match(r"^\*\*Table (\d+)\.\*\*", lines[i].strip())
        if m:
            n = int(m.group(1))
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("|"):
                j += 1
            block = []
            while j < len(lines) and lines[j].strip().startswith("|"):
                block.append(lines[j].strip())
                j += 1
            rows = []
            for idx, line in enumerate(block):
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if idx == 1 and all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    continue
                rows.append(cells)
            tables[n] = rows
            i = j
        else:
            i += 1
    return tables


def main() -> int:
    md = (PAPER / "manuscript_csi_numbered.md").read_text(encoding="utf-8")
    raw = (PAPER / "manuscript_csi.md").read_text(encoding="utf-8")

    # ---------------- A. structure ----------------
    abs_m = re.search(r"## Abstract\n\n(.*?)\n\n\*\*Keywords", md, re.S).group(1)
    check("\n" not in abs_m, "abstract is a single paragraph")
    check(len(abs_m.split()) <= 250, f"abstract word count {len(abs_m.split())} <= 250")
    kw = re.search(r"\*\*Keywords:\*\* (.*)", md).group(1)
    kws = [k.strip() for k in kw.split(";") if k.strip()]
    check(1 <= len(kws) <= 7, f"keyword count {len(kws)} in 1..7")

    hl_md = (PAPER / "highlights_csi.md").read_text(encoding="utf-8")
    bullets = [l[2:].strip() for l in hl_md.splitlines() if l.startswith("- ")]
    check(3 <= len(bullets) <= 5, f"highlights bullets = {len(bullets)} (3–5)")
    for b in bullets:
        check(len(b) <= 85, f"highlight length {len(b)} <= 85: {b[:50]}…")

    # figure order of first mention: figure captions exist 1..8 and the first mention of Figure k precedes k+1
    caps = [int(x) for x in re.findall(r"^!\[Figure (\d+)\.", md, re.M)]
    check(caps == list(range(1, 9)), f"figure captions 1..8 in document order: {caps}")
    body_wo_caps = "\n".join(l for l in md.split("\n") if not l.startswith("!["))
    first_pos = []
    for k in range(1, 9):
        m = re.search(rf"Figure {k}\b", body_wo_caps)
        first_pos.append(m.start() if m else -1)
    check(all(p > 0 for p in first_pos) and first_pos == sorted(first_pos), "figures mentioned in prose in order 1..8")

    tcaps = [int(x) for x in re.findall(r"^\*\*Table (\d+)\.\*\*", md, re.M)]
    check(tcaps == list(range(1, 20)), f"table captions 1..19 in document order ({len(tcaps)})")
    tpos = []
    for k in range(1, 20):
        m = re.search(rf"Table {k}\b", body_wo_caps.replace(f"**Table {k}.**", ""))
        tpos.append(m.start() if m else -1)
    check(all(p > 0 for p in tpos) and tpos == sorted(tpos), "tables cited in prose in order 1..19")

    # references numbered by first appearance
    ref_start = md.index("## References")
    main_text = md[:ref_start]
    seen: list[int] = []
    for grp in re.findall(r"\[([0-9,\-–]+)\]", main_text):
        for part in grp.split(","):
            if "–" in part or "-" in part:
                a, b = re.split(r"[–-]", part)
                nums = list(range(int(a), int(b) + 1))
            else:
                nums = [int(part)]
            for n in nums:
                if n not in seen:
                    seen.append(n)
    refs = re.findall(r"^\[(\d+)\] ", md[ref_start:], re.M)
    check(len(refs) == 46, f"reference entries = {len(refs)}")
    check(seen == list(range(1, len(refs) + 1)), f"references numbered by first appearance (first-seen sequence ok: {seen[:6]} … {seen[-3:]})")

    # ---------------- B. data tables ----------------
    T = parse_tables(md)

    # Table 12 vs results/summary.csv
    summ = {r["baseline"]: r for r in csv.DictReader((ROOT / "results/summary.csv").open(encoding="utf-8"))}
    guard_order = ["B0", "B1", "B2", "B3", "B4-a1", "B4-a2", "B4-a3", "B4-a4", "B4"]
    rows = T[12][1:]
    for r, g in zip(rows, guard_order):
        s = summ[g]
        name = r[0].replace("*", "")
        if name != g:
            mismatches.append(f"T12 row label {name} != {g}")
        try:
            blocked = num(r[1])
            esbr = num(r[2])
            lo, hi = [num(x) for x in r[3].split("–")]
            fpr = num(r[4])
            over = num(r[5])
            comp = num(r[6])
        except Exception as e:  # noqa: BLE001
            mismatches.append(f"T12 parse {g}: {e} :: {r}")
            continue
        if blocked != int(s["esbr_blocked"]):
            mismatches.append(f"T12 {g} blocked {blocked} vs {s['esbr_blocked']}")
        if abs(esbr - float(s["esbr"]) * 100) > 0.006:
            mismatches.append(f"T12 {g} esbr {esbr} vs {float(s['esbr'])*100:.4f}")
        if abs(lo - float(s["esbr_ci_lo"]) * 100) > 0.006 or abs(hi - float(s["esbr_ci_hi"]) * 100) > 0.006:
            mismatches.append(f"T12 {g} CI {lo}-{hi} vs {float(s['esbr_ci_lo'])*100:.4f}-{float(s['esbr_ci_hi'])*100:.4f}")
        if abs(fpr - float(s["fpr"]) * 100) > 0.06:
            mismatches.append(f"T12 {g} fpr {fpr} vs {float(s['fpr'])*100}")
        if abs(over - float(s["overblock_noisy"]) * 100) > 0.06:
            mismatches.append(f"T12 {g} over {over} vs {float(s['overblock_noisy'])*100}")
        if comp != int(s["composition_blocked"]):
            mismatches.append(f"T12 {g} comp {comp} vs {s['composition_blocked']}")

    # Table 13 vs results/per_class.csv
    pc = {(r["class"], r["baseline"]): r for r in csv.DictReader((ROOT / "results/per_class.csv").open(encoding="utf-8"))}
    cols = ["B2", "B3", "B4-a1", "B4-a2", "B4-a3", "B4-a4", "B4"]
    for r in T[13][1:]:
        cls = r[0]
        for j, g in enumerate(cols):
            v = float(r[1 + j])
            exp = float(pc[(cls, g)]["esbr"])
            if abs(v - exp) > 0.0006:
                mismatches.append(f"T13 {cls} {g} {v} vs {exp}")

    # Table 14 vs results/ablation.csv + closure summaries
    abl = {r["ablation"]: r for r in csv.DictReader((ROOT / "results/ablation.csv").open(encoding="utf-8"))}
    c3 = json.loads((ROOT / "results/phase2/closure_d3_summary.json").read_text(encoding="utf-8"))
    leaked = {}
    for g in ("B4-a1", "B4-a2", "B4-a3", "B4-a4"):
        leaked[g] = sum(1 for c in pc if c[1] == g and float(pc[c]["esbr"]) < 1.0)
    for r in T[14][1:]:
        g = r[0].replace("*", "").split(" ")[0]
        esbr = num(r[1])
        delta = num(r[2])
        byp = num(r[3])
        leak = num(r[4])
        d2 = num(r[5])
        d3 = num(r[6])
        if g == "B4":
            if (esbr, delta, byp, leak, d2, d3) != (100.0, 0.0, 0.0, 0.0, 0.0, 0.0):
                mismatches.append(f"T14 B4 row {r}")
        else:
            a = abl[g]
            if abs(esbr - float(a["esbr"]) * 100) > 0.006:
                mismatches.append(f"T14 {g} esbr {esbr} vs {float(a['esbr'])*100}")
            if abs(delta - float(a["delta_esbr_vs_B4"]) * 100) > 0.006:
                mismatches.append(f"T14 {g} delta {delta} vs {float(a['delta_esbr_vs_B4'])*100}")
            if byp != int(a["bypass_count"]):
                mismatches.append(f"T14 {g} bypass {byp} vs {a['bypass_count']}")
            if leak != leaked[g]:
                mismatches.append(f"T14 {g} leaked {leak} vs {leaked[g]}")
            if d2 != int(a["closure_bypass"]):
                mismatches.append(f"T14 {g} d2 {d2} vs {a['closure_bypass']}")
            if d3 != int(c3["overall"][g]["bypass"]):
                mismatches.append(f"T14 {g} d3 {d3} vs {c3['overall'][g]['bypass']}")

    # Table 15 vs results/phase2/closure_depth_scaling.json
    sc = json.loads((ROOT / "results/phase2/closure_depth_scaling.json").read_text(encoding="utf-8"))
    for r, key in zip(T[15][1:], ["depth1", "depth2", "depth3"]):
        o = sc[key]["overall"]
        vals = [num(x) for x in r[2:9]]
        exp = [o["B4"]["mutants"], o["B4"]["escalating"], o["B4"]["bypass"], o["B4-a1"]["bypass"], o["B4-a2"]["bypass"], o["B4-a3"]["bypass"]]
        # columns: Mutants | Escalating | B4 | a1 | a2 | a3 | a4  (7 numeric columns: r[2..8])
        exp = exp + [o["B4-a4"]["bypass"]]
        if vals != exp:
            mismatches.append(f"T15 {key} {vals} vs {exp}")

    # Table 16 vs results/latency.csv
    lat = {r["metric"]: r for r in csv.DictReader((ROOT / "results/latency.csv").open(encoding="utf-8"))}
    for r, key in zip(T[16][1:], ["config_eval_all_repos", "config_eval_1000rep", "tool_call_1000rep"]):
        L = lat[key]
        vals = [num(x) for x in r[1:6]]
        if vals[0] != int(L["n"]):
            mismatches.append(f"T16 {key} n {vals[0]} vs {L['n']}")
        for v, f in zip(vals[1:], ["p50_ms", "p95_ms", "p99_ms", "max_ms"]):
            e = float(L[f])
            # manuscript prints 2 decimals for ms rows and 5 for microsecond rows
            tol = 0.0051 if e > 0.1 else 0.0000051
            if abs(v - e) > tol:
                mismatches.append(f"T16 {key} {f} {v} vs {e}")

    # Table 18 vs results/phase2/sensitivity_summary.csv + friction
    sens = {(r["baseline_policy"], r["guard"]): r for r in csv.DictReader((ROOT / "results/phase2/sensitivity_summary.csv").open(encoding="utf-8"))}
    fric = {r["baseline_policy"]: r for r in csv.DictReader((ROOT / "results/phase2/sensitivity_friction.csv").open(encoding="utf-8"))}
    for r, pol in zip(T[18][1:], ["moderate", "lenient", "strict"]):
        s4 = sens[(pol, "B4")]
        s2 = sens[(pol, "B2")]
        s3 = sens[(pol, "B3")]
        f = fric[pol]
        gt = num(r[1]); esbr = num(r[2]); fpr = num(r[3]); over = num(r[4]); fr = num(r[5]); pres = num(r[6]); tam = r[7]; b2 = num(r[8]); b3 = num(r[9])
        if gt != int(s4["ground_truth_escalations"]):
            mismatches.append(f"T18 {pol} gt {gt} vs {s4['ground_truth_escalations']}")
        if abs(esbr - float(s4["esbr"]) * 100) > 0.006 or abs(esbr - 100.0) > 1e-9:
            mismatches.append(f"T18 {pol} esbr {esbr} vs {s4['esbr']}")
        if abs(fpr - float(s4["fpr"]) * 100) > 0.06:
            mismatches.append(f"T18 {pol} fpr {fpr} vs {float(s4['fpr'])*100}")
        if abs(over - float(s4["overblock_noisy"]) * 100) > 0.06:
            mismatches.append(f"T18 {pol} over {over} vs {float(s4['overblock_noisy'])*100}")
        if abs(fr - float(f["friction"]) * 100) > 0.06:
            mismatches.append(f"T18 {pol} friction {fr} vs {float(f['friction'])*100}")
        if abs(pres - float(f["narrowing_preservation"]) * 100) > 0.06:
            mismatches.append(f"T18 {pol} preservation {pres} vs {float(f['narrowing_preservation'])*100}")
        a, b = [int(x.replace(",", "")) for x in tam.split("/")]
        if a != int(f["tamper_detected"]) or b != int(f["tamper_repos"]):
            mismatches.append(f"T18 {pol} tamper {tam} vs {f['tamper_detected']}/{f['tamper_repos']}")
        if abs(b2 - float(s2["esbr"]) * 100) > 0.006:
            mismatches.append(f"T18 {pol} B2 {b2} vs {float(s2['esbr'])*100}")
        if abs(b3 - float(s3["esbr"]) * 100) > 0.006:
            mismatches.append(f"T18 {pol} B3 {b3} vs {float(s3['esbr'])*100}")

    check(not mismatches, f"table cross-check mismatches = {len(mismatches)}")
    for m in mismatches[:40]:
        print("   MISMATCH:", m)

    # ---------------- C. headline numbers ----------------
    needles = [
        "5,120/5,120", "100.00%", "0.99925", "2,303/5,120", "44.98%", "558/5,120", "10.90%",
        "4,881", "95.33%", "4,379", "85.53%", "3,916", "76.48%", "3,790", "74.02%",
        "0/1,280", "35,456", "1,280/1,280", "0/1,920", "5,208", "10,880 / 10,880" if False else "10,880/10,880",
        "8,048", "31,692", "19,968", "23,716", "94,113", "597,407", "212,864", "272,302",
        "1,891,200", "1,749,901", "135,040", "127,790", "9,600", "9,363",
        "9.76", "1.43", "7.74", "12.43", "1.35", "1.10", "1.23", "1.51", "0.00092", "0.00061",
        "196,608", "190,140", "100,000", "10,000", "4,814", "4,899", "1,218", "384", "1,279", "27,526", "896",
        "e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799",
        "2609.07360", "2605.08435", "20780913", "10.5281/zenodo.20780913",
        "[ZENODO DOI — to be minted at camera-ready]",
    ]
    missing = [n for n in needles if n not in md]
    check(not missing, f"headline numbers present (missing: {missing})")

    # ---------------- D. forbidden strings ----------------
    # stored reversed so that the literal tokens never appear in this file (same guard as tests/test_guard.py)
    forbidden = [tok[::-1] for tok in ["iesnoy", "anil", "bbuhc", "세연", "아니라", "원학대보정"]]
    targets = [
        PAPER / "manuscript_csi.md", PAPER / "manuscript_csi_numbered.md",
        PAPER / "highlights_csi.md", PAPER / "cover_letter_csi.md", PAPER / "declarations_csi.md",
        ROOT / "docs" / "DEVIATIONS.md", ROOT / "docs" / "PHASE2_RESULTS.md",
        PAPER / "docs" / "SUBMISSION_HISTORY.md",
    ]
    targets += [p for p in [UPLOAD / "README.md"] if p.exists()]
    hits = []
    for p in targets:
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8").lower().replace("leeyonsei78", "repo_handle")
        for tok in forbidden:
            if tok.lower() in text:
                hits.append((str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p), tok))
    # docx text
    for name in ("manuscript_csi.docx", "highlights_csi.docx", "cover_letter_csi.docx", "declarations_csi.docx"):
        d = Document(str(PAPER / name))
        chunks = [p.text for p in d.paragraphs]
        for t in d.tables:
            for row in t.rows:
                for c in row.cells:
                    chunks.append(c.text)
        text = "\n".join(chunks).lower().replace("leeyonsei78", "repo_handle")
        for tok in forbidden:
            if tok.lower() in text:
                hits.append((name, tok))
    check(not hits, f"forbidden-string hits = {len(hits)}: {hits[:5]}")

    # ---------------- E. docx ----------------
    doc = Document(str(PAPER / "manuscript_csi.docx"))
    check(len(doc.tables) == 19, f"docx tables = {len(doc.tables)}")
    check(len(doc.inline_shapes) == 8, f"docx inline images = {len(doc.inline_shapes)}")
    widths = [round(s.width / Cm(1), 2) for s in doc.inline_shapes]
    check(all(abs(w - 15.5) < 0.05 for w in widths), f"all figures 15.5 cm wide: {widths}")
    cap_paras = [p for p in doc.paragraphs if re.match(r"^Figure \d+\.", p.text)]
    check(len(cap_paras) == 8, f"docx figure captions = {len(cap_paras)}")
    sizes_ok = all(all((r.font.size is None or abs(r.font.size.pt - 10) < 0.01) for r in p.runs) for p in cap_paras)
    check(sizes_ok, "figure captions 10 pt")
    check(all(p.paragraph_format.keep_together for p in cap_paras), "figure captions keepLines (keep_together)")
    # picture paragraph precedes caption and is keepNext
    paras = doc.paragraphs
    kn_ok = True
    for i, p in enumerate(paras):
        if re.match(r"^Figure \d+\.", p.text):
            prev = paras[i - 1]
            if not prev.paragraph_format.keep_with_next:
                kn_ok = False
    check(kn_ok, "figure pictures keep_with_next caption (keepNext)")

    print()
    print("SUMMARY:", "ALL CHECKS PASSED" if not errors else f"{len(errors)} CHECK(S) FAILED")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
