"""Build the Empirical Software Engineering (Springer) submission documents from
``paper/manuscript_emse.md``.

* resolves ``{{cite:key1,key2}}`` tokens into Springer Basic author-date citations
  ``(Author Year; Author Year)`` and appends the alphabetical reference list from
  ``paper/references_emse.json``;
* builds ``manuscript_emse.docx`` (Times New Roman 11 pt, US Letter, 2.54 cm margins; figures
  embedded at 15.5 cm width with 10 pt captions carrying keepNext/keepLines; pipe tables as
  Table Grid 8.5 pt; hanging-indent reference list);
* builds ``cover_letter_emse.docx`` and ``declarations_emse.docx`` from their markdown sources;
* stages the upload bundle at ``/workspace/documents/emse-upload-20261228``.

Usage::

    python paper/build_docx_emse.py            # all documents -> paper/ and the upload bundle
    python paper/build_docx_emse.py --no-bundle
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper"
UPLOAD = Path("/workspace/documents/emse-upload-20261228")

CITE_RE = re.compile(r"\{\{cite:([a-zA-Z0-9_,\-\s]+)\}\}")
INLINE_RE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)")
FIG_RE = re.compile(r"^!\[(.*)\]\((.*)\)\s*$")
NUM_ITEM_RE = re.compile(r"^(\d+)\.\s+(.*)$")
CAPTION_RE = re.compile(r"^(\*\*(Table \d+\.|Figure \d+\.)\*\*|(Table \d+\.|Figure \d+\.))\s*(.*)$")


# ---------------------------------------------------------------------------
# author-date citations
# ---------------------------------------------------------------------------
def resolve_citations(md: str, refs: dict[str, dict]) -> tuple[str, list[str]]:
    """Replace ``{{cite:key,...}}`` with ``(Author Year; ...)`` and return the cited keys."""
    cited: list[str] = []
    missing: set[str] = set()

    def repl(match: re.Match) -> str:
        keys = [k.strip() for k in match.group(1).split(",") if k.strip()]
        labels = []
        for k in keys:
            if k not in refs:
                missing.add(k)
                continue
            if k not in cited:
                cited.append(k)
            labels.append(refs[k]["cite"])
        return "(" + "; ".join(labels) + ")"

    out = CITE_RE.sub(repl, md)
    if missing:
        raise KeyError(f"unknown citation keys: {sorted(missing)}")
    return out, cited


# ---------------------------------------------------------------------------
# docx helpers (same layout as the CSI builder)
# ---------------------------------------------------------------------------
FONT = "Times New Roman"


def _set_style_font(style, size: float, bold: bool | None = None):
    style.font.name = FONT
    style.font.size = Pt(size)
    style.font.color.rgb = RGBColor(0, 0, 0)
    if bold is not None:
        style.font.bold = bold
    rpr = style.element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.append(rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), FONT)


def new_doc() -> Document:
    doc = Document()
    _set_style_font(doc.styles["Normal"], 11)
    for nm, sz in (("Heading 1", 13), ("Heading 2", 11.5), ("Heading 3", 11), ("Title", 16)):
        if nm in [s.name for s in doc.styles]:
            _set_style_font(doc.styles[nm], sz, bold=True)
            try:
                doc.styles[nm].font.color.rgb = RGBColor(0, 0, 0)
            except Exception:
                pass
    for sec in doc.sections:
        sec.page_width = Cm(21.59)
        sec.page_height = Cm(27.94)
        for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
            setattr(sec, side, Cm(2.54))
    _add_page_number_footer(doc)
    return doc


def _add_page_number_footer(doc: Document) -> None:
    section = doc.sections[0]
    p = section.footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    f1 = OxmlElement("w:fldChar")
    f1.set(qn("w:fldCharType"), "begin")
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = "PAGE"
    f2 = OxmlElement("w:fldChar")
    f2.set(qn("w:fldCharType"), "end")
    run._r.append(f1)
    run._r.append(it)
    run._r.append(f2)


def _add_inline(paragraph, text: str, base_size: float | None = None) -> None:
    for part in INLINE_RE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            if base_size is not None:
                run.font.size = Pt(base_size - 0.5)
            else:
                run.font.size = Pt(9.5)
            continue
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            run.italic = True
        else:
            run = paragraph.add_run(part)
        if base_size is not None:
            run.font.size = Pt(base_size)


def _add_paragraph(doc: Document, text: str, size: float | None = None, keep_next: bool = False,
                   keep_together: bool = False, space_after: float = 6, indent_left: float | None = None,
                   first_line: float | None = None, align=None):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_after = Pt(space_after)
    pf.keep_with_next = keep_next
    pf.keep_together = keep_together
    if indent_left is not None:
        pf.left_indent = Cm(indent_left)
    if first_line is not None:
        pf.first_line_indent = Cm(first_line)
    if align is not None:
        p.alignment = align
    _add_inline(p, text, size)
    return p


def _add_table(doc: Document, lines: list[str], font_size: float = 8.5) -> None:
    rows = []
    aligns: list[str] = []
    for idx, line in enumerate(lines):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if idx == 1 and all(re.fullmatch(r":?-{3,}:?", c.replace(" ", "")) for c in cells):
            for c in cells:
                cc = c.replace(" ", "")
                if cc.startswith(":") and cc.endswith(":"):
                    aligns.append("center")
                elif cc.endswith(":"):
                    aligns.append("right")
                else:
                    aligns.append("left")
            continue
        rows.append(cells)
    n_cols = max(len(r) for r in rows)
    table = doc.add_table(rows=0, cols=n_cols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    for r_idx, cells in enumerate(rows):
        row = table.add_row()
        for c_idx in range(n_cols):
            text = cells[c_idx] if c_idx < len(cells) else ""
            cell = row.cells[c_idx]
            cell.text = ""
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(1)
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.keep_with_next = False
            p.paragraph_format.keep_together = True
            if r_idx == 0:
                run = p.add_run(text.replace("**", ""))
                run.bold = True
                run.font.size = Pt(font_size)
                run.font.name = FONT
            else:
                _add_inline(p, text, base_size=font_size)
            if c_idx < len(aligns) and aligns[c_idx] in ("right", "center"):
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT if aligns[c_idx] == "right" else WD_ALIGN_PARAGRAPH.CENTER
    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(4)
    sp.paragraph_format.keep_with_next = False


def _add_figure(doc: Document, alt: str, rel_path: str, width_cm: float = 15.5) -> None:
    img = PAPER / rel_path
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.keep_with_next = True
    p_img.paragraph_format.keep_together = True
    p_img.paragraph_format.space_after = Pt(2)
    p_img.add_run().add_picture(str(img), width=Cm(width_cm))
    p_cap = doc.add_paragraph()
    p_cap.paragraph_format.keep_together = True
    p_cap.paragraph_format.space_after = Pt(10)
    m = re.match(r"^(Figure \d+\.)\s*(.*)$", alt)
    if m:
        r1 = p_cap.add_run(m.group(1) + " ")
        r1.bold = True
        r1.font.size = Pt(10)
        _add_inline(p_cap, m.group(2), base_size=10)
    else:
        _add_inline(p_cap, alt, base_size=10)


def build_manuscript(resolved_md: str, out_path: Path) -> dict:
    doc = new_doc()
    lines = resolved_md.split("\n")
    i = 0
    in_refs = False
    stats = {"tables": 0, "figures": 0, "refs": 0}
    while i < len(lines):
        line = lines[i].rstrip()
        s = line.strip()
        if not s:
            i += 1
            continue
        if s.startswith("<!-- REFERENCES"):
            i += 1
            continue
        if s == "## References":
            doc.add_heading("References", level=1)
            in_refs = True
            i += 1
            continue
        if in_refs:
            _add_paragraph(doc, s, space_after=4, indent_left=0.7, first_line=-0.7, keep_together=True)
            stats["refs"] += 1
            i += 1
            continue
        if s.startswith("# "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(10)
            run = p.add_run(s[2:])
            run.bold = True
            run.font.size = Pt(16)
            i += 1
            continue
        if s.startswith("### "):
            doc.add_heading(s[4:], level=2)
            i += 1
            continue
        if s.startswith("## "):
            doc.add_heading(s[3:], level=1)
            i += 1
            continue
        if s.startswith("|"):
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(lines[i])
                i += 1
            _add_table(doc, block)
            stats["tables"] += 1
            continue
        mfig = FIG_RE.match(s)
        if mfig:
            _add_figure(doc, mfig.group(1), mfig.group(2))
            stats["figures"] += 1
            i += 1
            continue
        mcap = CAPTION_RE.match(s)
        if mcap and mcap.group(4).startswith("**Table"):
            _add_paragraph(doc, s, keep_next=True, keep_together=True, space_after=4)
            i += 1
            continue
        if s.startswith("- "):
            _add_paragraph(doc, "•\t" + s[2:], indent_left=0.6, first_line=-0.4, space_after=3, keep_together=True)
            i += 1
            continue
        mnum = NUM_ITEM_RE.match(s)
        if mnum:
            _add_paragraph(doc, s, indent_left=0.6, first_line=-0.6, space_after=4, keep_together=True)
            i += 1
            continue
        _add_paragraph(doc, s, space_after=6, align=WD_ALIGN_PARAGRAPH.JUSTIFY)
        i += 1

    cp = doc.core_properties
    cp.title = "A Narrowing-Only Conformance Contract for AI Coding-Agent Configuration"
    cp.author = "Jongjae Lee"
    cp.last_modified_by = "Jongjae Lee"
    cp.subject = "Empirical Software Engineering submission"
    doc.save(str(out_path))
    return stats


def build_simple_docx(md_path: Path, out_path: Path, title: str | None = None, heading: str | None = None) -> None:
    text = md_path.read_text(encoding="utf-8")
    doc = new_doc()
    if heading:
        doc.add_heading(heading, level=1)
    for block in [b.strip("\n") for b in text.strip().split("\n\n")]:
        block = block.strip()
        if not block:
            continue
        if block.startswith("# "):
            doc.add_heading(block[2:].strip(), level=1)
            continue
        if block.startswith("## "):
            doc.add_heading(block[3:].strip(), level=2)
            continue
        lines = block.split("\n")
        if all(l.startswith("- ") for l in lines):
            for l in lines:
                p = doc.add_paragraph(style="List Bullet")
                _add_inline(p, l[2:])
            continue
        para = " ".join(l.strip() for l in lines)
        _add_paragraph(doc, para, space_after=8, align=WD_ALIGN_PARAGRAPH.JUSTIFY if len(para) > 200 else None)
    cp = doc.core_properties
    cp.title = title or md_path.stem
    cp.author = "Jongjae Lee"
    cp.last_modified_by = "Jongjae Lee"
    doc.save(str(out_path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-bundle", action="store_true")
    args = parser.parse_args(argv)

    refs = json.loads((PAPER / "references_emse.json").read_text(encoding="utf-8"))
    md = (PAPER / "manuscript_emse.md").read_text(encoding="utf-8")
    resolved, cited = resolve_citations(md, refs)
    ordered = sorted(cited, key=lambda k: (refs[k]["sort"].lower(), k))
    ref_lines = [refs[k]["ref"] for k in ordered]
    resolved = resolved.replace("<!-- REFERENCES -->", "## References\n\n" + "\n\n".join(ref_lines))
    (PAPER / "manuscript_emse_final.md").write_text(resolved, encoding="utf-8")
    print(f"citations resolved: {len(cited)} cited references ({len(ref_lines)} entries, author-date)")

    stats = build_manuscript(resolved, PAPER / "manuscript_emse.docx")
    print("manuscript_emse.docx:", stats)

    build_simple_docx(PAPER / "cover_letter_emse.md", PAPER / "cover_letter_emse.docx", title="Cover letter — EMSE submission")
    build_simple_docx(PAPER / "declarations_emse.md", PAPER / "declarations_emse.docx", title="Declarations — EMSE submission")

    if not args.no_bundle:
        UPLOAD.mkdir(parents=True, exist_ok=True)
        (UPLOAD / "figures").mkdir(exist_ok=True)
        import shutil

        for name in ("manuscript_emse.docx", "cover_letter_emse.docx", "declarations_emse.docx"):
            shutil.copy2(PAPER / name, UPLOAD / name)
        for n in range(1, 12):
            shutil.copy2(PAPER / "figures_emse" / f"Figure_{n}.png", UPLOAD / "figures" / f"Figure_{n}.png")
        print("upload bundle staged at", UPLOAD)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
