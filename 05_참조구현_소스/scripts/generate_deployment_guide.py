"""Generate `비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx` from the Markdown deployment guide."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from generate_docs import (  # noqa: E402
    DESIGN_FIGS_DIR,
    add_code_block,
    add_embedded_png,
    add_footer_page_numbers,
    add_styled_table,
    setup_base_document,
)

MD_PATH = ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md"
OUT_DOCX = ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx"
OUT_DOCX_FALLBACK = ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0_최신본.docx"


def _strip_md_inline(txt: str) -> str:
    txt = re.sub(r"\*\*(.+?)\*\*", r"\1", txt)
    txt = re.sub(r"\[([^\]]+)\]\(#[^)]+\)", r"\1", txt)
    txt = txt.replace("`", "")
    return txt.strip()


def build_deployment_guide_docx() -> None:
    md_lines = MD_PATH.read_text(encoding="utf-8").splitlines()
    doc = setup_base_document(left=0.87, right=0.87, top=0.82, bottom=0.82)
    add_footer_page_numbers(doc, "비서앱 그들만의리그 배포 및 연동 가이드 v1.0")

    i = 0
    in_code = False
    code_buf: list[str] = []
    in_table = False
    table_rows: list[list[str]] = []

    def flush_table() -> None:
        nonlocal in_table, table_rows
        if table_rows:
            add_styled_table(doc, table_rows, font_size=8.5)
        in_table = False
        table_rows = []

    while i < len(md_lines):
        line = md_lines[i]
        stripped = line.strip()

        # Code fences
        if stripped.startswith("```"):
            flush_table()
            if not in_code:
                in_code = True
                code_buf = []
            else:
                add_code_block(doc, "\n".join(code_buf))
                in_code = False
                code_buf = []
            i += 1
            continue

        if in_code:
            code_buf.append(line)
            i += 1
            continue

        # Markdown tables
        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [_strip_md_inline(c) for c in stripped.strip("|").split("|")]
            # Skip markdown alignment separator row | :--- | :--- |
            if all(re.match(r"^:?-{2,}:?$", c.replace(" ", "")) for c in cells):
                i += 1
                continue
            in_table = True
            table_rows.append(cells)
            i += 1
            continue
        elif in_table:
            flush_table()

        if not stripped or stripped == "---":
            i += 1
            continue

        # Headings
        if stripped.startswith("# "):
            title = doc.add_heading(_strip_md_inline(stripped[2:]), level=1)
            title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif stripped.startswith("## "):
            h_txt = _strip_md_inline(stripped[3:])
            if h_txt.startswith("2장."):
                add_embedded_png(
                    doc,
                    DESIGN_FIGS_DIR / "fig02.png",
                    caption="그림 2. 개인 도메인 · 폐쇄 사내망 도메인 · 하이브리드 브리지 게이트웨이 토폴로지",
                    width_in=5.6,
                )
            doc.add_heading(h_txt, level=1)
            if h_txt.startswith("1장."):
                add_embedded_png(
                    doc,
                    DESIGN_FIGS_DIR / "fig01.png",
                    caption="그림 1. 그들만의리그 3계층 우체국 모델 — 비서앱 · 어댑터(tol-core) · 중립 릴레이(tol_relay)",
                    width_in=5.6,
                )
        elif stripped.startswith("### "):
            doc.add_heading(_strip_md_inline(stripped[4:]), level=2)
        elif stripped.startswith("#### "):
            doc.add_heading(_strip_md_inline(stripped[5:]), level=3)
        elif stripped.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(14)
            p.paragraph_format.space_after = Pt(4)
            r = p.add_run(_strip_md_inline(stripped[2:]))
            r.font.size = Pt(9.5)
            r.font.color.rgb = RGBColor(40, 70, 110)
        elif stripped.startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.space_after = Pt(3)
            r = p.add_run(_strip_md_inline(stripped[2:]))
            r.font.size = Pt(10)
        elif re.match(r"^\d+\.\s+", stripped):
            p = doc.add_paragraph(style="List Number")
            p.paragraph_format.space_after = Pt(3)
            body = re.sub(r"^\d+\.\s+", "", stripped)
            r = p.add_run(_strip_md_inline(body))
            r.font.size = Pt(10)
        else:
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(4)
            r = p.add_run(_strip_md_inline(stripped))
            r.font.size = Pt(10)

        i += 1

    flush_table()
    try:
        doc.save(str(OUT_DOCX))
        print(f"Generated {OUT_DOCX}")
    except PermissionError:
        doc.save(str(OUT_DOCX_FALLBACK))
        print(f"Primary file locked by viewer; generated {OUT_DOCX_FALLBACK}")


if __name__ == "__main__":
    build_deployment_guide_docx()
