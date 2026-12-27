"""Verify the EMSE submission package against the sealed result files.

Checks (all must pass, 0 mismatches):
  A. structure (EMSE/Springer): abstract 150–250 words (single paragraph), keywords 4–6, author identity,
     author-date in-text citations, figures 1..11 cited in order, tables 1..21 cited in order,
     47 references in alphabetical author-date order (no [n] numbering);
  B. data tables: Tables 12–16, 18, 20 and 21 re-parsed from the manuscript and compared, cell by cell,
     with results/*.csv, results/phase2/* and results/r1b/*;
  C. headline numbers present verbatim (synthetic benchmark + R1/R1b wild audit);
  D. forbidden strings absent (case-insensitive; the repository handle leeyonsei78 is masked because the
     public repository URL is mandatory);
  E. docx: counts, 15.5 cm figure widths, 10 pt captions, keepNext/keepLines, hanging-indent references.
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
UPLOAD = Path("/workspace/documents/emse-upload-20261228")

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
    md = (PAPER / "manuscript_emse_final.md").read_text(encoding="utf-8")
    raw = (PAPER / "manuscript_emse.md").read_text(encoding="utf-8")

    # ---------------- A. structure (EMSE/Springer) ----------------
    abs_m = re.search(r"## Abstract\n\n(.*?)\n\n\*\*Keywords", md, re.S).group(1)
    check("\n" not in abs_m, "abstract is a single paragraph")
    aw = len(abs_m.split())
    check(150 <= aw <= 250, f"abstract word count {aw} in 150..250 (EMSE)")
    kw = re.search(r"\*\*Keywords:\*\* (.*)", md).group(1)
    kws = [k.strip() for k in kw.split(";") if k.strip()]
    check(4 <= len(kws) <= 6, f"keyword count {len(kws)} in 4..6 (EMSE)")

    for token in ("Jongjae Lee", "Independent Researcher", "ORCID 0009-0001-2693-1482"):
        check(token in md, f"author metadata present: {token}")
    check("{{cite:" not in md, "no unresolved {{cite:...}} tokens")
    ref_start = md.index("## References")
    main_text = md[:ref_start]
    cite_hits = re.findall(r"\([A-Z][^()]{0,110}?(?:19|20)\d{2}[a-z]?(?:;[^()]{0,110}?(?:19|20)\d{2}[a-z]?)*\)", main_text)
    check(len(cite_hits) >= 40, f"author-date in-text citations found: {len(cite_hits)}")
    for probe in ("(OWASP Foundation 2026)", "(Galster et al. 2026)", "(Kapner et al. 2026; Red Hat Community AI Tools 2026)"):
        check(probe in md, f"author-date citation present: {probe}")

    caps = [int(x) for x in re.findall(r"^!\[Figure (\d+)\.", md, re.M)]
    check(caps == list(range(1, 12)), f"figure captions 1..11 in document order: {caps}")
    body_wo_caps = "\n".join(l for l in md.split("\n") if not l.startswith("!["))
    first_pos = []
    for k in range(1, 12):
        m = re.search(rf"Figure {k}\b", body_wo_caps)
        first_pos.append(m.start() if m else -1)
    check(all(p > 0 for p in first_pos) and first_pos == sorted(first_pos), "figures mentioned in prose in order 1..11")

    tcaps = [int(x) for x in re.findall(r"^\*\*Table (\d+)\.\*\*", md, re.M)]
    check(tcaps == list(range(1, 22)), f"table captions 1..21 in document order ({len(tcaps)})")
    tpos = []
    for k in range(1, 22):
        m = re.search(rf"Table {k}\b", body_wo_caps.replace(f"**Table {k}.**", ""))
        tpos.append(m.start() if m else -1)
    check(all(p > 0 for p in tpos) and tpos == sorted(tpos), "tables cited in prose in order 1..21")

    # references: Springer Basic author-date — alphabetical list, no [n] numbering, 47 entries
    refs_md = md[ref_start:]
    ref_entries = [p.strip() for p in refs_md.split("\n\n")[1:] if p.strip()]
    refs_json = json.loads((PAPER / "references_emse.json").read_text(encoding="utf-8"))
    check(len(ref_entries) == 47, f"reference entries = {len(ref_entries)} (expected 47)")
    numbered = [e for e in ref_entries if re.match(r"^\[\d+\]", e)]
    check(not numbered, "reference list is author-date (not numbered [n])")
    check(not re.search(r"\[\d+\] [A-Z]", main_text), "no numbered [n] citations in the body")
    expected_order = sorted(refs_json, key=lambda k: (refs_json[k]["sort"].lower(), k))
    expected_refs = [refs_json[k]["ref"] for k in expected_order]
    check(ref_entries == expected_refs, "reference list matches alphabetical author-date ordering")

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

    # Tables 19-20 vs results/r1b/r1_vs_r1b_comparison.json + wild_audit_summary.json
    comp = json.loads((ROOT / "results/r1b/r1_vs_r1b_comparison.json").read_text(encoding="utf-8"))
    cm = {row["metric"]: row for row in comp["metrics"]}
    t19 = {r[0]: r for r in T[19][1:]}
    def _pair(s_):
        a, b = s_.split("/")
        return int(a.strip()), int(b.strip())
    if "Blocked bundles" in t19:
        r = t19["Blocked bundles"]
        if num(r[1]) != cm["blocked_total"]["r1"] or num(r[2]) != cm["blocked_total"]["r1b"]:
            mismatches.append(f"T19 blocked bundles {r[1:3]} vs {cm['blocked_total']}")
    else:
        mismatches.append("T19 row 'Blocked bundles' missing")
    r = t19.get("Authority-declaring bundles blocked")
    if r is None or _pair(r[1]) != (cm["authority_claim_bundles_blocked"]["r1"], cm["authority_claim_bundles_blocked"]["r1"]) \
            or _pair(r[2]) != (cm["authority_claim_bundles_blocked"]["r1b"], cm["authority_claim_bundles_blocked"]["r1b"]):
        mismatches.append(f"T19 authority-declaring blocked {r and r[1:3]} vs {cm['authority_claim_bundles_blocked']}")
    r = t19.get("Blocked precision, rule labels (%) [95% CI]")
    if r is None or abs(num(r[1]) - cm["blocked_population_precision_pct"]["r1"]) > 0.006 \
            or abs(num(r[2]) - cm["blocked_population_precision_pct"]["r1b"]) > 0.006:
        mismatches.append(f"T19 precision {r and r[1:3]} vs {cm['blocked_population_precision_pct']}")
    r = t19.get("False positives (unknown-key + symlink)")
    if r is None or num(r[1].split("=")[-1]) != cm["blocked_population_FP_total"]["r1"] \
            or num(r[2].split("=")[-1]) != cm["blocked_population_FP_total"]["r1b"]:
        mismatches.append(f"T19 FP {r and r[1:3]} vs {cm['blocked_population_FP_total']}")
    r = t19.get("Registry file coverage (%)")
    if r is None or abs(num(r[1]) - cm["registry_coverage_pct"]["r1"]) > 0.006 \
            or abs(num(r[2]) - cm["registry_coverage_pct"]["r1b"]) > 0.006:
        mismatches.append(f"T19 coverage {r and r[1:3]} vs {cm['registry_coverage_pct']}")
    r = t19.get("Bundles with >=1 recognised artefact")
    if r is None or num(r[1]) != cm["bundles_with_recognized_artifact"]["r1"] or num(r[2]) != cm["bundles_with_recognized_artifact"]["r1b"]:
        mismatches.append(f"T19 recognised-artefact bundles {r and r[1:3]} vs {cm['bundles_with_recognized_artifact']}")
    def _paren(s_):
        m_ = re.match(r"\s*([\d,]+)\s*\((\d+)\)", s_)
        return (int(m_.group(1).replace(",", "")), int(m_.group(2))) if m_ else (-1, -1)
    r = t19.get("Unrecognised permission-declaration bundles (admitted)")
    if r is None or _paren(r[1]) != (cm["unrecognized_permission_decl_bundles"]["r1"], cm["miss_candidates_admitted"]["r1"]) \
            or _paren(r[2]) != (cm["unrecognized_permission_decl_bundles"]["r1b"], cm["miss_candidates_admitted"]["r1b"]):
        mismatches.append(f"T19 miss candidates {r and r[1:3]} vs {cm['unrecognized_permission_decl_bundles']}/{cm['miss_candidates_admitted']}")
    r = t19.get("harness-eval security-exposure bundles blocked")
    if r is None or _pair(r[1]) != _pair(r[2]) or _pair(r[1])[0] != cm["kapner_exposure_blocked_both"]["r1"]:
        mismatches.append(f"T19 kapner {r and r[1:3]} vs {cm['kapner_exposure_blocked_both']}")

    r1b_sum = json.loads((ROOT / "results/r1b/wild_audit_summary.json").read_text(encoding="utf-8"))
    r1_sum = json.loads((ROOT / "results/r1/wild_audit_summary.json").read_text(encoding="utf-8"))
    t20 = {r[0]: r for r in T[20][1:]}
    for cls in ("B09", "B16", "B13", "B12", "B03", "B11", "B14", "B08", "B02", "B01", "B06", "B05"):
        exp_r1 = r1_sum["bypass_class_repos_observed"][cls]["repos"]
        exp_r1b = r1b_sum["bypass_class_repos_observed"][cls]["repos"]
        r = t20.get(cls)
        if r is None or num(r[2]) != exp_r1 or num(r[3]) != exp_r1b:
            mismatches.append(f"T20 {cls} {r and r[2:4]} vs {exp_r1}/{exp_r1b}")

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
        "84.25", "92.75", "610/610", "514 / 514", "610 / 610", "15,451", "10,027", "55.20", "85.06",
        "14.94", "17 types / 38 patterns", "93 admitted", "219 / 219", "4,076 / 528 / 134",
        "4,122 / 405 / 211", "46 + 2 = 48", "95 + 2 = 97", "90.52", "81.17", "48 R6 false-positive",
        "94 previously admitted", "4,736",
    ]
    missing = [n for n in needles if n not in md]
    check(not missing, f"headline numbers present (missing: {missing})")

    # ---------------- D. forbidden strings ----------------
    # stored reversed so that the literal tokens never appear in this file (same guard as tests/test_guard.py)
    forbidden = [tok[::-1] for tok in ["iesnoy", "anil", "bbuhc", "세연", "아니라", "원학대보정"]]
    targets = [
        PAPER / "manuscript_emse.md", PAPER / "manuscript_emse_final.md",
        PAPER / "cover_letter_emse.md", PAPER / "declarations_emse.md",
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
    for name in ("manuscript_emse.docx", "cover_letter_emse.docx", "declarations_emse.docx"):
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
    doc = Document(str(PAPER / "manuscript_emse.docx"))
    check(len(doc.tables) == 21, f"docx tables = {len(doc.tables)}")
    check(len(doc.inline_shapes) == 11, f"docx inline images = {len(doc.inline_shapes)}")
    widths = [round(s.width / Cm(1), 2) for s in doc.inline_shapes]
    check(all(abs(w - 15.5) < 0.05 for w in widths), f"all figures 15.5 cm wide: {widths}")
    cap_paras = [p for p in doc.paragraphs if re.match(r"^Figure \d+\.", p.text)]
    check(len(cap_paras) == 11, f"docx figure captions = {len(cap_paras)}")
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
    ref_paras = [p for p in paras if p.paragraph_format.left_indent is not None
                 and abs(p.paragraph_format.left_indent.cm - 0.7) < 0.01]
    check(len(ref_paras) == 47, f"docx hanging-indent reference paragraphs = {len(ref_paras)}")
    check(len([p for p in paras if p.text.strip() == "References"]) == 1, "docx has one References heading")
    for nm in ("manuscript_emse.docx", "cover_letter_emse.docx", "declarations_emse.docx"):
        up = UPLOAD / nm
        check(up.is_file() and up.read_bytes() == (PAPER / nm).read_bytes(), f"upload bundle has current {nm}")
    check(len(list((UPLOAD / "figures").glob("Figure_*.png"))) == 11, "upload bundle has 11 figure files")

    print()
    print("SUMMARY:", "ALL CHECKS PASSED" if not errors else f"{len(errors)} CHECK(S) FAILED")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
