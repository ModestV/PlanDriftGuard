"""Build the journal DOCX (Informatics and Automation template) from paper/*.md.

python paper/build_docx.py  ->  submission/PlanDriftGuard_IA_manuscript.docx
Uses the journal's own template file as the base so page setup and styles are inherited.
"""
import copy
import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Mm, Pt

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "submission/template/ia_template.docx"
OUT = ROOT / "submission/PlanDriftGuard_IA_manuscript.docx"
FONT = "Times New Roman"


def clear_body(doc):
    body = doc.element.body
    for el in list(body):
        if el.tag != qn("w:sectPr"):
            body.remove(el)


def set_font(run, size=10, bold=None, italic=None, name=FONT):
    run.font.name = name
    run.font.size = Pt(size)
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = rpr.makeelement(qn("w:rFonts"), {})
        rpr.append(rfonts)
    for k in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(k), name)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


MATH = [(r"\\dots", "…"), (r"\\in", "∈"), (r"\\mathrm\{(\w+)\}", r"\1"), (r"\\text\{([^}]*)\}", r"\1"),
        (r"\\\{", "{"), (r"\\\}", "}"), (r"\\pi", "π"), (r"\\le", "≤")]


def add_math(par, expr, size):
    for a, b in MATH:
        expr = re.sub(a, b, expr)
    for tok in re.split(r"(_\{[^}]*\}|_\w)", expr):
        if not tok:
            continue
        if tok.startswith("_"):
            r = par.add_run(tok[1:].strip("{}"))
            set_font(r, size, italic=True)
            r.font.subscript = True
        else:
            r = par.add_run(tok)
            set_font(r, size, italic=True)


def add_inline(par, text, size=10, bold=False):
    parts = re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\$[^$]+\$)", text)
    for p in parts:
        if not p:
            continue
        if p.startswith("**"):
            r = par.add_run(p[2:-2])
            set_font(r, size, bold=True)
        elif p.startswith("`"):
            r = par.add_run(p[1:-1])
            set_font(r, size - 1, name="Courier New", bold=bold)
        elif p.startswith("$"):
            add_math(par, p[1:-1], size)
        else:
            r = par.add_run(p)
            set_font(r, size, bold=bold)


def para(doc, text="", size=10, bold=False, align=WD_ALIGN_PARAGRAPH.JUSTIFY, indent=True, space_after=0, keep=False):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.first_line_indent = Mm(10) if indent else Mm(0)
    pf.space_before = Pt(0)
    pf.space_after = Pt(space_after)
    pf.line_spacing = 1.0
    pf.keep_with_next = keep
    p.alignment = align
    if text:
        add_inline(p, text, size, bold)
    return p


def table(doc, caption, rows):
    para(doc, caption, size=9, align=WD_ALIGN_PARAGRAPH.LEFT, indent=False, keep=True)
    t = doc.add_table(rows=len(rows), cols=len(rows[0]))
    t.style = doc.styles["Table Grid"] if "Table Grid" in [s.name for s in doc.styles] else None
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate(rows):
        for j, cell in enumerate(row):
            c = t.cell(i, j)
            c.text = ""
            p = c.paragraphs[0]
            p.paragraph_format.first_line_indent = Mm(0)
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT if j == 0 else WD_ALIGN_PARAGRAPH.CENTER
            add_inline(p, cell, size=8, bold=(i == 0))
    if t.style is None:
        tbl = t._element
        borders = tbl.tblPr.makeelement(qn("w:tblBorders"), {})
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            e = borders.makeelement(qn(f"w:{edge}"), {qn("w:val"): "single", qn("w:sz"): "4", qn("w:color"): "000000"})
            borders.append(e)
        tbl.tblPr.append(borders)
    para(doc)


def figure(doc, path, caption):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Mm(0)
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(ROOT / path), width=Mm(104))
    para(doc, caption, size=9, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False)
    para(doc)


def render(doc, md_path):
    lines = Path(md_path).read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        if not line:
            i += 1
            continue
        if line.startswith("@authors"):
            para(doc, line[9:].strip(), bold=True, align=WD_ALIGN_PARAGRAPH.LEFT, indent=False)
        elif line.startswith("@title"):
            para(doc, line[7:].strip(), bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, space_after=6)
        elif line.startswith("@cite"):
            para(doc, line[6:].strip(), size=9, indent=True)
        elif line.startswith("@abstract"):
            txt = line[10:].strip()
            head, rest = txt.split(" ", 1)
            p = para(doc, "", size=9)
            r = p.add_run(head + " ")
            set_font(r, 9, bold=True)
            add_inline(p, rest, 9)
        elif line.startswith("@keywords"):
            txt = line[10:].strip()
            head, rest = txt.split(":", 1)
            p = para(doc, "", size=9, space_after=6)
            r = p.add_run(head + ":")
            set_font(r, 9, bold=True)
            add_inline(p, rest, 9)
        elif line.startswith("@authorinfo") or line.startswith("@ack"):
            para(doc, line.split(" ", 1)[1].strip(), size=9)
        elif line.startswith("@figure"):
            figure(doc, line[8:].strip(), lines[i + 1].strip())
            i += 1
        elif line.startswith("@table"):
            caption = line[7:].strip()
            rows = []
            i += 1
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r"-+", c) for c in cells):
                    rows.append(cells)
                i += 1
            table(doc, caption, rows)
            continue
        elif line.startswith("## "):
            para(doc, line[3:], bold=True, indent=True, keep=True)
        elif line.startswith("# "):
            para(doc, line[2:], bold=True, indent=True, keep=True)
        elif line.startswith("УДК"):
            para(doc, line, align=WD_ALIGN_PARAGRAPH.LEFT, indent=False)
        elif re.match(r"^- ", line):
            para(doc, "– " + line[2:])
        elif re.match(r"^\d+\. ", line):
            para(doc, line)
        elif line.startswith("@refs"):
            para(doc, line[6:].strip(), bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, keep=True)
        elif line.startswith("@ref "):
            p = para(doc, line[5:].strip(), size=9, indent=False)
            p.paragraph_format.left_indent = Mm(5)
            p.paragraph_format.first_line_indent = Mm(-5)
        else:
            para(doc, line)
        i += 1


def main():
    doc = Document(str(TEMPLATE))
    clear_body(doc)
    s = doc.sections[0]
    s.page_width, s.page_height = Mm(148), Mm(210)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(s, side, Mm(20))
    settings = doc.settings.element
    ah = settings.find(qn("w:autoHyphenation"))
    if ah is not None:
        ah.set(qn("w:val"), "false")
    for part in ("manuscript_ru.md", "references.md", "english_part.md", "references_en.md"):
        path = ROOT / "paper" / part
        if path.exists():
            render(doc, path)
            para(doc)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(OUT))
    print("saved", OUT)


if __name__ == "__main__":
    main()
