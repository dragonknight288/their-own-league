"""Generate publication-grade Korean patent filing & architecture `.docx` deliverables.

Reads the baseline `.docx` drafts in `c:/Data/their-own-league_gemini`, applies all
patent/architecture upgrades and contradiction fixes, computes live cryptographic
test vectors from `tol_core`, embeds the extracted PNG diagrams cleanly, and outputs:
1. `특허 명세서_출원제출용_최종본.docx` (KIPO Electronic Filing Format + Claims 1–52)
2. `특허 출원 참고자료 및 선행기술 대비표.docx` (Appendices A–D + Prosecution Strategy)
3. `설계서 v1.0 최종본.docx` (Unified v1.0 Final Architecture + Test Vectors + Implementation Ref)
"""

from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

import docx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.shared import Inches, Pt, RGBColor
from docx.table import Table
from docx.text.paragraph import Paragraph

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tol_core.crypto import (  # noqa: E402
    assistant_id_from_public_key,
    canonical_json,
    confirmation_code,
    envelope_signing_bytes,
    sha256_hex,
    sign_bytes,
    verify_bytes,
)

PATENT_SRC = ROOT / "특허 최종본 초안.docx"
DESIGN_SRC = ROOT / "설계서 v1.0 초안.docx"
PATENT_FIGS_DIR = ROOT / "assets" / "patent_figs"
DESIGN_FIGS_DIR = ROOT / "assets" / "design_figs"

OUT_PATENT_FORMAL = ROOT / "특허 명세서_출원제출용_최종본.docx"
OUT_PATENT_COMPANION = ROOT / "특허 출원 참고자료 및 선행기술 대비표.docx"
OUT_DESIGN_FINAL = ROOT / "설계서 v1.0 최종본.docx"


# ---------------------------------------------------------------------------
# Docx Block Reader & Styling Helpers
# ---------------------------------------------------------------------------


def load_doc_blocks(path: Path) -> list[tuple[str, int, Any]]:
    """Return ordered list of `('p', p_idx, Paragraph)` or `('t', t_idx, Table)`."""
    src = docx.Document(str(path))
    blocks: list[tuple[str, int, Any]] = []
    pi = ti = 0
    for child in src.element.body:
        if isinstance(child, CT_P):
            blocks.append(("p", pi, Paragraph(child, src)))
            pi += 1
        elif isinstance(child, CT_Tbl):
            blocks.append(("t", ti, Table(child, src)))
            ti += 1
    return blocks


def setup_base_document(*, left: float = 0.9, right: float = 0.9, top: float = 0.85, bottom: float = 0.85) -> docx.Document:
    doc = docx.Document()
    sec = doc.sections[0]
    sec.page_width = Inches(8.27)  # A4 standard for KIPO & Korean engineering docs
    sec.page_height = Inches(11.69)
    sec.left_margin = Inches(left)
    sec.right_margin = Inches(right)
    sec.top_margin = Inches(top)
    sec.bottom_margin = Inches(bottom)

    style = doc.styles["Normal"]
    style.font.name = "맑은 고딕"
    style.font.size = Pt(10)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "맑은 고딕")
    style.paragraph_format.space_after = Pt(4)
    style.paragraph_format.line_spacing = 1.25

    for hname, sz, color in [
        ("Heading 1", 15, (20, 48, 92)),
        ("Heading 2", 12, (32, 74, 135)),
        ("Heading 3", 10.5, (52, 101, 164)),
    ]:
        h = doc.styles[hname]
        h.font.name = "맑은 고딕"
        h._element.rPr.rFonts.set(qn("w:eastAsia"), "맑은 고딕")
        h.font.size = Pt(sz)
        h.font.bold = True
        h.font.color.rgb = RGBColor(*color)
        h.paragraph_format.space_before = Pt(10)
        h.paragraph_format.space_after = Pt(4)
    return doc


def add_styled_table(
    doc: docx.Document,
    rows_data: list[list[str]],
    *,
    header_bg: str = "1E3A5F",
    stripe_bg: str = "F4F7FA",
    font_size: int = 9,
) -> Table:
    if not rows_data:
        return doc.add_table(rows=1, cols=1)
    ncols = max(len(r) for r in rows_data)
    tbl = doc.add_table(rows=len(rows_data), cols=ncols)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = True

    # Set thin borders on entire table
    tblPr = tbl._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="B0BEC5"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="B0BEC5"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="CFD8DC"/>'
        '<w:left w:val="none"/><w:right w:val="none"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="ECEFF1"/>'
        "</w:tblBorders>"
    )
    tblPr.append(borders)

    for r_i, row in enumerate(rows_data):
        trPr = tbl.rows[r_i]._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))
        if r_i == 0:
            trPr.append(OxmlElement("w:tblHeader"))
        for c_i in range(ncols):
            cell = tbl.cell(r_i, c_i)
            txt = row[c_i].strip() if c_i < len(row) else ""
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.15
            run = p.add_run(txt)
            run.font.name = "맑은 고딕"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "맑은 고딕")
            run.font.size = Pt(font_size)
            tcPr = cell._tc.get_or_add_tcPr()
            if r_i == 0:
                run.font.bold = True
                run.font.color.rgb = RGBColor(255, 255, 255)
                tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{header_bg}"/>'))
            elif r_i % 2 == 1:
                tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{stripe_bg}"/>'))
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(4)
    return tbl


def copy_table_data(src_tbl: Table, transform_fn=None) -> list[list[str]]:
    out: list[list[str]] = []
    for row in src_tbl.rows:
        r_vals = []
        for cell in row.cells:
            t = cell.text.strip()
            if transform_fn is not None:
                t = transform_fn(t)
            r_vals.append(t)
        out.append(r_vals)
    return out


def add_kipo_bracket(doc: docx.Document, tag: str, *, major: bool = False) -> Paragraph:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12 if major else 8)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.keep_with_next = True
    if major:
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = p.add_run(tag)
    run.font.name = "맑은 고딕"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "맑은 고딕")
    run.font.size = Pt(12 if major else 10.5)
    run.font.bold = True
    run.font.color.rgb = RGBColor(15, 35, 70)
    return p


def add_code_block(doc: docx.Document, code_text: str) -> Paragraph:
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.2)
    p.paragraph_format.space_before = Pt(3)
    p.paragraph_format.space_after = Pt(5)
    p.paragraph_format.line_spacing = 1.08
    pPr = p._p.get_or_add_pPr()
    pPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="F1F4F8"/>'))
    run = p.add_run(code_text)
    run.font.name = "Consolas"
    run.font.size = Pt(8.5)
    return p


def add_embedded_png(doc: docx.Document, png_path: Path, caption: str = "", width_in: float = 5.8) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.keep_with_next = bool(caption)
    p.add_run().add_picture(str(png_path), width=Inches(width_in))
    if caption:
        cp = doc.add_paragraph()
        cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cp.paragraph_format.space_after = Pt(8)
        r = cp.add_run(caption)
        r.font.size = Pt(9)
        r.font.italic = True
        r.font.color.rgb = RGBColor(80, 90, 105)


def add_footer_page_numbers(doc: docx.Document, left_label: str) -> None:
    sec = doc.sections[0]
    footer = sec.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = p.add_run(f"{left_label}   |   - ")
    r1.font.size = Pt(8.5)
    r1.font.color.rgb = RGBColor(110, 115, 125)
    fld = parse_xml(r'<w:fldSimple %s w:instr="PAGE"/>' % nsdecls("w"))
    p._p.append(fld)
    r2 = p.add_run(" -")
    r2.font.size = Pt(8.5)
    r2.font.color.rgb = RGBColor(110, 115, 125)


# ---------------------------------------------------------------------------
# Text Normalization & Scrubbing for Patent Submission
# ---------------------------------------------------------------------------


_RE_EVIDENCE_PARENS = re.compile(r"\s*\(근거:\s*[^)]+\)")
_RE_INTERNAL_IDS = re.compile(r"(?:N-P|P-NEW|N-D|D-NEW|AS-Q|A-NEW|ET-)\d+[①-⑩]?")


def clean_patent_prose(text: str) -> str:
    """Scrub working-draft meeting tags and unify '메쉬' spelling for KIPO filing."""
    t = text.replace("매쉬", "메쉬")
    t = _RE_EVIDENCE_PARENS.sub("", t)
    t = t.replace("ET-387 합의에 따른 것이다.", "표시 안정성 및 공정한 질서 유지를 위한 것이다.")
    t = t.replace("이벤트 트윈에 관하여 양쪽 합의로 확정된 사항(2026-11-15)은 다음과 같다.", "이벤트 트윈 객체에 적용되는 운영 및 무결성 규칙의 일 실시예는 다음과 같다.")
    t = t.replace(
        "본 발명의 기본 전제는 다음 두 주인 결정(2026-11-20)이다.",
        "본 발명의 기본 동작 원칙은 다음과 같다.",
    )
    t = t.replace(
        "비서들끼리 공유되거나 공개되는 정보는 반드시 주인의 승인이 있어야 하며, 특히 주인의 정보와 관련된 것 모두에 적용된다(전제 1 — 주인 승인 필수).",
        "에이전트들 사이에 공유되거나 공개되는 정보는 반드시 주인의 사전 승인을 전제로 하며, 특히 주인의 신상·일정·위치·성향 정보와 관련된 모든 공유에 적용된다(제1 기본 원칙 — 주인 승인 필수).",
    )
    t = t.replace(
        "주인의 지시는 비서 간 상의, 릴레이 정책 및 어댑터 동작을 포함한 모든 동작보다 우선하며, 릴레이·승인 게이트·보안 실드 실행을 포함한 모든 구성요소는 주인 지시 최우선 원칙 위에서 동작한다(전제 2 — 주인 지시 최우선).",
        "주인의 명시적 지시는 에이전트 간 자동 조율, 릴레이 정책 및 어댑터 동작을 포함한 모든 자동화된 처리보다 우선하며, 릴레이·승인 게이트·보안 실드 모듈을 포함한 전체 시스템 구성요소는 이러한 주인 지시 최우선 원칙 위에서 동작한다(제2 기본 원칙 — 주인 지시 최우선).",
    )
    t = t.replace("P-NEW152②의 통지 기록", "최초 재통지 기록")
    t = t.replace("P-NEW153③의 통지 기록", "후속 통지 기록")
    t = t.replace("N-D58 불일치 표시", "원장 순번·논리 순서 불일치 표시")
    t = t.replace("부록 A의 대비표에 정리하였다.", "종래 기술의 한계를 극복하기 위한 대비 기준을 제공한다.")
    # Catch any lingering internal tag
    t = _RE_INTERNAL_IDS.sub("소정 규칙", t)
    return t.strip()


def apply_specific_patent_fixes(p_idx: int, txt: str) -> str:
    """Apply surgical legal/technical fixes to specific paragraphs of Patent Detailed Description & Claims."""
    t = clean_patent_prose(txt)

    # P[131]: §4 Invite link TTL harmonization
    if p_idx == 131:
        t = (
            "연결은 초대를 통해서만 시작된다. 초대를 발급하는 에이전트는 1회용 초대 링크(QR 코드를 포함할 수 있다)를 생성하고(S130), "
            "일 실시예에서 초대 링크의 유효 기간은 10분(변형예에서는 최대 72시간)으로 설정되며, 해당 초대가 1회 수락되거나 새로운 초대가 "
            "재발급되면 기존 초대는 즉시 무효화된다. 일 실시예에서 자동 재발급 횟수는 소정 상한(예: 3회)으로 제한되며 상한 초과 시 주인의 "
            "명시적 결정을 거쳐 재발급된다. 초대에는 초기 정책의 제안(proposed_policy)이 포함될 수 있으며, 초대 링크는 릴레이가 상대에게 "
            "직접 전달하지 않고 주인 사이의 기존 채널(메신저, 이메일 등)로 사람이 직접 전달한다."
        )

    # P[181]: §13.1 Persona profile exclusive local storage (KR 10-2026-0076355 differentiation)
    if p_idx == 181:
        t += (
            " 본 실시예에서 상기 페르소나 프로파일 저장부(700)는 릴레이 서버(200)나 외부 중앙 서버가 아닌 주인 단말(110) 내부의 보안 저장 "
            "영역에만 배타적으로 배치되어, 중앙 서버에 사용자 귀속 페르소나 그래프를 구축·저장하지 않고도 단말 로컬 추론과 버전 해시 검증만으로 "
            "대행을 수행한다."
        )

    # P[200]: §14.3 Add 7th state 'frozen(동결)' explicitly matching Claim 34
    if p_idx == 200:
        t = t.replace(
            "completed(종료), cancelled(취소)를 포함하는 상태 기계로 관리되고",
            "completed(종료), cancelled(취소), frozen(동결)의 7가지 상태를 포함하는 상태 기계로 관리되고",
        )

    # P[202]: §14.3 Elaborate post-termination frozen state & replay restriction
    if p_idx == 202:
        t += (
            " 아울러 이벤트 트윈 객체가 종료(completed) 상태에 도달하면 동결(frozen) 상태로 전이되어 읽기 전용이 되며, "
            "동결 상태에서는 새로운 인터랙션을 접수하지 아니하고 동결된 트윈의 열람(replay)은 종료 시점의 구독자에게만 읽기 전용으로 허용된다."
        )

    # P[242]: 실시예 11 mention frozen transition cleanly
    if p_idx == 242:
        t = t.replace(
            "모임이 끝나면 트윈은 completed가 되고",
            "모임이 끝나면 트윈은 completed 상태로 전이된 뒤 읽기 전용의 frozen(동결) 상태로 전이되고",
        )

    # P[266]: §18.2 Fix '릴레이 서명 키' -> '에이전트의 등록된 서명 키' (matching Claim 44 & Claim 1(a))
    if p_idx == 266:
        t = t.replace("릴레이 서명 키의 교체는", "에이전트의 등록된 서명 키의 교체는")

    # P[407]: Claim 26 reinforce exclusive local terminal storage & no server graph upload
    if p_idx == 407:
        t = t.replace(
            "상기 프로파일은 주인 단말에만 보관되며 버전 번호와 프로파일 해시로 식별되는 단계",
            "상기 프로파일은 외부 서버에 페르소나 그래프로 업로드됨이 없이 주인 단말의 보안 저장 영역에만 배타적으로 보관되며 버전 번호와 프로파일 해시로 식별되는 단계",
        )

    # P[423]: Claim 34 unify terminology (completed -> 종료 등)
    if p_idx == 423:
        t = t.replace("모집 중·확정·진행 중·종료·취소·동결을", "draft(초안)·recruiting(모집 중)·confirmed(확정)·in_progress(진행 중)·completed(종료)·cancelled(취소)·frozen(동결)을")

    # Claims 43, 46, 47, 48: Fix dependency '제37항에 있어서,' -> '제1항에 있어서,'
    if p_idx in (441, 447, 449, 451):
        t = re.sub(r"^제37항에 있어서,", "제1항에 있어서,", t)

    # Claim 44 (P[443]): Fix '릴레이의 서명 키' -> '에이전트의 등록된 서명 키'
    if p_idx == 443:
        t = t.replace("상기 릴레이의 서명 키가 분실·파괴되어", "상기 에이전트의 등록된 서명 키가 분실 또는 파괴되어")

    return t


# ---------------------------------------------------------------------------
# Build 1: Formal KIPO Patent Specification (`특허 명세서_출원제출용_최종본.docx`)
# ---------------------------------------------------------------------------


def generate_patent_formal(blocks: list[tuple[str, int, Any]]) -> None:
    doc = setup_base_document(left=0.95, right=0.95, top=0.87, bottom=0.87)
    add_footer_page_numbers(doc, "【특허청 출원 제출용 명세서 — 그들만의리그】")

    # Cover sheet with blank applicant/inventor fields preserved
    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = title_p.add_run("특허출원 명세서 (출원 제출용 최종본)")
    r.font.size = Pt(16)
    r.font.bold = True
    r.font.color.rgb = RGBColor(15, 35, 70)

    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r2 = sub_p.add_run("개인비서 에이전트 간 동의 기반 조율 중계 시스템 및 방법")
    r2.font.size = Pt(12)
    r2.font.bold = True

    for btype, bidx, bobj in blocks:
        if btype == "t" and bidx == 0:
            tdata = copy_table_data(bobj, transform_fn=clean_patent_prose)
            # Update status row without filling blank personal/company info
            for row in tdata:
                if row[0] == "명세서 버전":
                    row[1] = "v1.1 출원 제출용 최종본 (청구항 1~52 · 도면 1~13)"
                elif row[0] == "상태":
                    row[1] = "특허로 제출용 정식 서식화 · 인용/주체 오류 정정 완료 (출원인/발명자란 공란 유지)"
                elif row[0] == "초안 작성일":
                    row[0] = "문서 정비일"
                    row[1] = "특허로 전자출원 제출용 정식 서식 정리본"
                elif row[0] == "선행 근거 자료":
                    row[1] = "개인·사내·하이브리드 비서 메쉬 네트워크 설계서 및 참조 구현(tol_core / tol_relay)"
            add_styled_table(doc, tdata, font_size=9.5)
            break

    doc.add_page_break()
    add_kipo_bracket(doc, "【명세서】", major=True)

    p_map = {idx: obj for typ, idx, obj in blocks if typ == "p"}
    t_map = {idx: obj for typ, idx, obj in blocks if typ == "t"}

    def emit_p(text: str, *, bullet: bool = False, numbered: bool = False, prefix: str = "") -> None:
        style = "List Bullet" if bullet else ("List Number" if numbered else "Normal")
        p = doc.add_paragraph(style=style)
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.25
        full = f"{prefix}{text}" if prefix else text
        run = p.add_run(full)
        run.font.size = Pt(10)

    # 【발명의 명칭】
    add_kipo_bracket(doc, "【발명의 명칭】")
    emit_p(clean_patent_prose(p_map[18].text))

    # 【기술분야】
    add_kipo_bracket(doc, "【기술분야】")
    for idx in range(20, 27):
        emit_p(apply_specific_patent_fixes(idx, p_map[idx].text))

    # 【배경기술】
    add_kipo_bracket(doc, "【배경기술】")
    for idx in range(28, 38):
        emit_p(clean_patent_prose(p_map[idx].text))

    # 【선행기술문헌】
    add_kipo_bracket(doc, "【선행기술문헌】")
    add_kipo_bracket(doc, "【특허문헌】")
    for idx in range(40, 45):
        emit_p(p_map[idx].text, bullet=True)
    add_kipo_bracket(doc, "【비특허문헌】")
    for idx in range(46, 51):
        emit_p(apply_specific_patent_fixes(idx, p_map[idx].text), bullet=(idx < 50))

    # 【발명의 내용】
    add_kipo_bracket(doc, "【발명의 내용】", major=True)
    add_kipo_bracket(doc, "【해결하려는 과제】")
    emit_p(clean_patent_prose(p_map[53].text))
    for idx in range(54, 71):
        emit_p(clean_patent_prose(p_map[idx].text), bullet=True)
    emit_p(
        "과제 18. 릴레이의 수신 시각 기준 롤링 속도 제한에서 거부 시도가 발송 한도를 소모하지 않게 하면서 다음 발송 가능 예상 시각을 안내하고, "
        "페어링 위에 2층 토픽 룸을 구축하되 멤버별 입장 시점 잠금 천장과 에폭(epoch) 하이브리드 키 회전을 적용하며, 모든 자동 동작보다 주인 지시가 최우선으로 관철되도록 한다.",
        bullet=True,
    )

    add_kipo_bracket(doc, "【과제의 해결 수단】")
    for idx in range(72, 86):
        is_bullet = 73 <= idx <= 78
        emit_p(clean_patent_prose(p_map[idx].text), bullet=is_bullet)
    emit_p(
        "과제 18에 대하여, 본 발명의 또 다른 실시 형태에서는 릴레이 수신 시각을 기준으로 롤링 24시간 창의 시간당·일당 발송 한도를 판정하되 "
        "한도 초과로 거부된 시도는 발송 건수에 산입하지 않고 다음 발송 가능 예상 시각 및 발송 식별자를 반환하며 자동 대기열을 운용하지 않는다. "
        "또한 페어링이 성립한 에이전트들 간에 제네시스 봉투의 정규 직렬화 해시로 바인딩된 토픽 룸을 개설하고 멤버별 입장 시점 정책 해시로 천장을 잠그며 "
        "멤버 변동·천장 변경·방장 승계 시 에폭(epoch) 대칭키를 하이브리드 방식으로 재분배한다."
    )

    add_kipo_bracket(doc, "【발명의 효과】")
    for idx in range(87, 105):
        emit_p(clean_patent_prose(p_map[idx].text), bullet=True)
    emit_p(
        "롤링 24시간 속도 제한에서 거부 시도가 한도에 산입되지 않고 다음 발송 가능 예상 시각이 회신되므로 불필요한 재전송 폭주를 억제할 수 있으며, "
        "2층 구조의 토픽 룸은 보수적인 단일 멤버에 의한 방 전체의 거부권을 배제하면서도 에폭 키 회전 및 2단계 탈퇴를 통해 전방·후방 기밀성을 보장한다.",
        bullet=True,
    )

    # 【도면의 간단한 설명】
    add_kipo_bracket(doc, "【도면의 간단한 설명】")
    for idx in range(106, 119):
        emit_p(clean_patent_prose(p_map[idx].text), bullet=True)

    # 【발명을 실시하기 위한 구체적인 내용】
    add_kipo_bracket(doc, "【발명을 실시하기 위한 구체적인 내용】", major=True)
    para_num = 1

    def emit_numbered(text: str) -> None:
        nonlocal para_num
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.25
        tag_r = p.add_run(f"【{para_num:04d}】 ")
        tag_r.font.bold = True
        tag_r.font.size = Pt(9.5)
        tag_r.font.color.rgb = RGBColor(45, 70, 110)
        body_r = p.add_run(text)
        body_r.font.size = Pt(10)
        para_num += 1

    # Opening paragraph P[121]
    emit_numbered(clean_patent_prose(p_map[121].text))
    # Section 1 Definitions P[122] + T[1]
    emit_kipo_sub = lambda title: doc.add_heading(clean_patent_prose(title), level=2)
    emit_kipo_sub(p_map[122].text)
    add_styled_table(doc, copy_table_data(t_map[1], transform_fn=clean_patent_prose), font_size=9)

    # Detailed sections P[124] .. P[350]
    for idx in range(124, 351):
        raw = p_map[idx].text.strip()
        if not raw:
            continue
        fixed = apply_specific_patent_fixes(idx, raw)
        # Check if heading (e.g., '2. 전체 구성', '10.1 ...', '실시예 1 — ...', '18.1 ...')
        is_major_h = bool(re.match(r"^\d+\.\s+[가-힣A-Za-z]", fixed))
        is_sub_h = bool(re.match(r"^\d+\.\d+\s+", fixed)) or fixed.startswith("실시예 ")
        if is_major_h and idx != 246:
            # Insert Embodiments 13 & 14 right before section 17 (P[245])
            if idx == 245:
                doc.add_heading("실시예 13 — 토픽 룸(2층 메쉬) 및 롤링 24시간 속도 제한 제어", level=3)
                emit_numbered(
                    "서로 1:1 페어링(paired) 상태에 있는 주인 갑·을·병의 에이전트들은 갑을 방장으로 하는 토픽 룸을 개설한다. "
                    "갑은 룸 상태의 정규 직렬화 해시(genesis_hash)를 바인딩한 genesis 봉투를 발송하고 1·2·3순위 승계자를 사전 지정한다. "
                    "을과 병은 각각 자신의 입장 시점 천장 버전과 정책 해시를 잠그므로, 한 멤버의 보수적 설정이 다른 멤버들의 조율을 일방적으로 차단하지 않는다. "
                    "새로운 멤버가 입장하거나 탈퇴(1단계 동결 후 에폭 키 회전, 2단계 탈퇴 확정)가 발생하면 에폭(epoch) 번호가 1 증가하고 "
                    "X25519로 래핑된 새로운 대칭 에폭 키가 잔존 활성 멤버들에게만 재배포되며, 방 봉투는 256B·1KB·4KB·16KB 버킷 크기로 패딩되어 전송된다. "
                    "한편, 페어링당 발송량이 릴레이 수신 시각 기준 롤링 24시간 창에서 시간당 100건 또는 일당 500건에 도달하면 릴레이는 초과 봉투를 거부하고 "
                    "다음 발송 가능 예상 시각(next_available_at)과 발송 식별자(send_id)를 반환하되, 거부된 시도는 발송 건수에 산입하지 않고 자동 대기열을 운용하지 않는다."
                )
                doc.add_heading("실시예 14 — 지배 전제(주인 승인 필수 및 주인 지시 최우선) 적용", level=3)
                emit_numbered(
                    "조율 도중 주인 갑이 진행 중이던 스레드의 즉각 중단 또는 폴링·수신 주기의 변경을 지시하면, 어댑터와 릴레이의 정책 엔진은 "
                    "진행 중이던 에이전트 간 자동 조율, 기존 정책 기본값 및 보안 실드 모듈 동작에 우선하여 즉시 해당 스레드의 추가 자동 발송을 차단하고 "
                    "신규 지시 주기를 적용하며, 그 지시 적용 이력을 감사 기록부에 남긴다."
                )
                doc.add_heading("실시예 15 — 다중 주체(기업 서비스 · 업무종사자 · 개별 AI 인턴) 개별 개성 조인 및 개인-기업 · 기업-기업 메쉬 중계", level=3)
                emit_numbered(
                    "릴레이 서버는 개인 사용자 단말의 개인 주체 에이전트뿐만 아니라, 기업의 업무종사자 주체 에이전트, 기업의 대외 고객응대·예약·물류 서비스를 담당하는 기업 서비스 주체 에이전트, "
                    "및 동일 조직 내 직무·성향별로 복수 생성되어 개별 개성 프로파일을 가지는 제1·제2 인공지능 인턴 에이전트 인스턴스까지 동일한 등록·서명·정책 엔진 상에 수용한다. "
                    "모든 참가 에이전트는 각자 페르소나 명칭, 역할, 응대 스타일·특성, 서비스 범위 및 대행 고지 표시를 포함하는 개별 개성 프로파일과 독립된 서명·암호화 키쌍을 보유한다. "
                    "특히 기업 서비스 주체 및 인공지능 인턴 에이전트가 등록될 때, 릴레이 서버는 비개인 조직 도메인 식별자 및 책임 감독자 에이전트 식별자의 존재를 필수 검증하여 미지정 등록을 거부하고, "
                    "감독자 에이전트의 퇴사 또는 자격 상실 시 사전 지정된 후임 감독자에게 감독권을 승계하거나 후임 미지정 시 피감독 서비스·인턴 에이전트의 키 및 페어링을 함께 정지시킨다. "
                    "이에 따라 개인-개인(P2P) 조율은 물론, 개인 주체와 기업 서비스·인턴 간의 개인-기업(B2C) 조율에서는 상대 기업 도메인의 조직 상한 정책을 자동 결합하고, "
                    "서로 다른 제1 기업 도메인과 제2 기업 도메인 간의 기업-기업(B2B) 조율에서는 양측 조직 상한 정책의 더 엄격한 교집합과 기업 간 연방 게이트웨이의 내부 원가·사번 필드 제거 및 양측 해시 감사 연계를 강제한다."
                )
            doc.add_heading(fixed, level=2)
        elif is_sub_h:
            doc.add_heading(fixed, level=3)
        else:
            emit_numbered(fixed)

    # 【부호의 설명】
    add_kipo_bracket(doc, "【부호의 설명】")
    t2_data = copy_table_data(t_map[2], transform_fn=clean_patent_prose)
    add_styled_table(doc, t2_data, font_size=9.5)

    # 【특허청구범위】
    doc.add_page_break()
    add_kipo_bracket(doc, "【특허청구범위】", major=True)
    # Claims 1..48 sit in paired paragraphs: label P[356+2*i], body P[357+2*i] for i in 0..47
    for c_num in range(1, 49):
        lbl_idx = 356 + (c_num - 1) * 2
        body_idx = lbl_idx + 1
        add_kipo_bracket(doc, f"【청구항 {c_num}】")
        body_fixed = apply_specific_patent_fixes(body_idx, p_map[body_idx].text)
        emit_p(body_fixed)

    # New Claims 49..52
    new_claims = [
        (
            49,
            "제1항에 있어서, 상기 릴레이는 상기 (d) 단계의 2차 판정에서 각 페어링의 발송량을 릴레이 수신 시각 기준의 롤링(rolling) 24시간 창으로 집계하여 시간당 제1 상한 및 일당 제2 상한의 초과 여부를 검사하고, 상기 상한에 도달한 봉투를 거부하는 경우 거부 응답에 다음 발송 가능 예상 시각 및 발송 식별자를 포함시켜 반환하되, 상기 거부된 시도는 상기 발송량 집계에 산입하지 아니하며 거부된 봉투에 대한 자동 대기열 발송을 수행하지 않는 것을 특징으로 하는 방법.",
        ),
        (
            50,
            "제1항에 있어서, 주인의 정보와 관련된 모든 공유·공개 행위는 주인의 사전 승인을 필수 전제로 하고, 주인의 명시적 지시가 입력된 경우 상기 에이전트 간 자동 조율, 연결별 정책 및 어댑터의 자동 동작에 우선하여 진행 중인 스레드의 자동 발송을 즉시 중단하거나 수신 주기를 즉시 변경하고 그 결과를 감사 기록에 남기는 것을 특징으로 하는 방법.",
        ),
        (
            51,
            "제1항에 있어서, 상기 (b) 단계의 페어링이 성립한 복수의 에이전트 위에 2층 구조의 토픽 룸(topic room)을 개설하는 단계; 방 상태의 정규 직렬화 해시를 바인딩한 제네시스 봉투를 발송하여 방 무결성을 고정하는 단계; 각 참가 멤버별로 입장 시점의 천장 버전 및 정책 해시를 잠그고, 천장 하향은 즉시 단독 적용하며 천장 상향은 소정 기한 내 전원 동의로 적용하는 단계; 및 멤버 변동, 천장 변경 또는 사전 지정된 순위에 따른 방장 승계 시 에폭(epoch) 대칭키를 잔존 활성 멤버의 공개키로 하이브리드 재분배하고 봉투를 고정 크기 버킷으로 패딩하여 전송하되, 탈퇴 시 대상 멤버 동결 및 키 회전 확인 후에 탈퇴를 확정하는 단계를 더 포함하는 방법.",
        ),
        (
            52,
            "제11항에 있어서, 상기 릴레이 수단은, 정책 변경 확인 응답의 유효성을 릴레이 원장 기록 시각을 단일 기준으로 판정하고 허용 범위 초과가 연속 누적되면 시계 불신 표기를 부여하는 시각 검증부; 에이전트 서명 키의 분실·파괴 시 주인 서명의 복구 봉투에 의해 소정 지연 기간 경과 후 키를 교체하고 지연 기간 중 페어링 상대 주인에게 비동의 간주 금지 방식의 풀(pull) 복구 통지를 제공하는 키 복구부; 릴레이 수신 시각 기준 롤링 24시간 창의 발송량을 검사하여 거부 시도를 산입하지 않고 다음 발송 가능 예상 시각을 반환하는 속도 제한부; 및 미확인 통지 항목의 상태 변경과 에스컬레이션 봉투 발송에 앞서 원장에 전이 마커를 선기록하여 원자적 전이를 수행하고 재시작 시 미완 전이를 복구하는 큐 관리부를 포함하는, 개인비서 에이전트 간 조율 중계 시스템.",
        ),
        (
            53,
            "제1항에 있어서, 상기 에이전트들은 개인 단말의 개인 주체, 조직의 업무종사자 주체, 기업의 대외 서비스를 대리하는 기업 서비스 주체 및 직무·성향별로 복수 인스턴스화되어 개별 개성 프로파일을 갖는 인공지능 인턴 주체 중 어느 하나 이상을 포함하고; 상기 릴레이는 기업 서비스 주체 또는 인공지능 인턴 주체의 등록 요청 시 비개인 조직 도메인 식별자 및 책임 감독자 에이전트 식별자의 바인딩을 필수 검증하며, 감독자 에이전트의 자격 상실 또는 퇴직 사건 수신 시 후임 감독자가 지정되어 있으면 감독권을 승계하고 후임 감독자가 없으면 해당 피감독 서비스·인턴 에이전트의 서명 키 및 페어링을 연동 정지시키는 것을 특징으로 하는 방법.",
        ),
        (
            54,
            "제53항에 있어서, 서로 다른 조직 도메인에 속한 제1 기업 주체(기업 서비스 또는 인공지능 인턴 포함)와 제2 기업 주체 간 조율 또는 개인 주체와 기업 주체 간 조율 시, 상기 릴레이는 송신 측 도메인의 조직 상한 정책과 수신 측 도메인의 조직 상한 정책의 교집합으로부터 최소 허용 공개등급 및 최소 정보 분류등급 상한을 산출하여 상기 2차 판정에 강제하고, 기업 간 연방 게이트웨이는 양측 조직 승인 확인 후 내부 원가·사번 필드를 제거하여 정제 해시를 양 도메인 감사 기록에 연계하는 것을 특징으로 하는 방법.",
        ),
    ]
    for c_num, c_body in new_claims:
        add_kipo_bracket(doc, f"【청구항 {c_num}】")
        emit_p(c_body)

    # 【요약서】
    doc.add_page_break()
    add_kipo_bracket(doc, "【요약서】", major=True)
    add_kipo_bracket(doc, "【요약】")
    emit_p(clean_patent_prose(p_map[458].text))
    add_kipo_bracket(doc, "【대표도】")
    emit_p("도 1")

    # 【도면】
    doc.add_page_break()
    add_kipo_bracket(doc, "【도면】", major=True)
    fig_captions = {i: clean_patent_prose(p_map[105 + i].text) for i in range(1, 14)}
    for i in range(1, 14):
        add_kipo_bracket(doc, f"【도 {i}】")
        png = PATENT_FIGS_DIR / f"fig{i:02d}.png"
        add_embedded_png(doc, png, caption=fig_captions[i], width_in=5.5)

    doc.save(str(OUT_PATENT_FORMAL))
    print(f"Generated {OUT_PATENT_FORMAL} (54 claims, 13 figures, {para_num-1} numbered paragraphs)")


# ---------------------------------------------------------------------------
# Build 2: Patent Companion Guide (`특허 출원 참고자료 및 선행기술 대비표.docx`)
# ---------------------------------------------------------------------------


def generate_patent_companion(blocks: list[tuple[str, int, Any]]) -> None:
    doc = setup_base_document()
    add_footer_page_numbers(doc, "특허 출원 참고자료 · 선행기술 대비표 · 분할출원 전략")

    h = doc.add_heading("그들만의리그 특허출원 참고자료 · 선행기술 대비표 · 보정 전략", level=1)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_note = doc.add_paragraph(
        "본 문서는 정식 출원 제출용 명세서(특허 명세서_출원제출용_최종본.docx)에서 분리한 "
        "출원 준비 참고자료(명세서 개선 내역, 선행기술 대비표, KIPRIS 2차 조사, 분할출원 전략, 출원 전 체크리스트 및 미확정 항목)이다. "
        "특허청 전자출원 시 본 문서는 제출하지 않는다."
    )
    p_note.paragraph_format.space_after = Pt(8)

    doc.add_heading("1. v1.0 초안 대비 특허 제출용 개선 내역 요약", level=2)
    improvements = [
        ["구분", "v1.0 초안 문제점", "출원 제출용 최종본 개선 내용"],
        ["KIPO 공식 전자출원 서식", "【명세서】【발명의 명칭】【청구항 N】【0001】 등 특허법 시행규칙 서식 태그 부재", "특허로 제출 표준 서식(【명세서】【기술분야】【배경기술】【선행기술문헌】【발명의 내용】【도면의 간단한 설명】【발명을 실시하기 위한 구체적인 내용】【부호의 설명】【특허청구범위】【요약서】【도면】) 완비 및 단락 번호 【0001】 부여"],
        ["내부 회의 태그·닉네임 제거", "명세서 본문·§18에 '(근거: N-P...)', 'ET-387', '동동', '동동3', 'Lee', '미확정 부록' 혼입 (명세서 기재불비 위험)", "명세서 본문에서 모든 내부 이슈 코드·대화 닉네임·미확정 부록 완전 제거 및 본 참고문서로 분리"],
        ["청구항 43, 46, 47, 48 인용오류 및 권리범위 축소 수정", "푸시 웨이크업 종속항인 '제37항'을 인용하여 선행기재 불비 및 불필요한 권리범위 축소 발생", "일반 중계·원장 무결성 발명에 맞게 독립항 '제1항' 인용으로 수정하여 보호범위 회복 및 선행기재 정합"],
        ["청구항 44 & §18.2 주체 오류 수정", "'상기 릴레이의 서명 키가 분실·파괴되어'로 기재되어 제1항(a) 에이전트 키 등록 구성과 충돌", "'상기 에이전트의 등록된 서명 키가 분실 또는 파괴되어'로 정정하여 제1항 및 §18.2와 완전 일치"],
        ["청구항 34 '동결(frozen)' 상태 명세서 뒷받침 보강", "청구항 34는 7상태(동결 포함)를 청구하나 상세 설명 §14.3은 6상태만 열거 (명세서 뒷받침 요건 위험)", "§14.3, §14.4 및 실시예 11에 frozen(동결) 상태와 2가지 동결 전이 경로(종료 후 읽기 전용 전이, 24시간 사회자 미선출 동결) 명시"],
        ["청구항 26 vs KR 10-2026-0076355 방어 강화", "선행문헌(링크브릭스호라이즌에이아이)의 서버형 페르소나 그래프와 차별점 명시 강화 필요", "§13.1·§13.3 및 청구항 26에 '외부 서버에 페르소나 그래프 업로드 없이 주인 단말에만 배타적 보관' 명시"],
        ["핵심 누락 청구항 신설 (청구항 49~54)", "v1.0 확정 롤링 24h 속도제한, 지배 전제(주인 지시 최우선), 토픽 룸(2층 메쉬), 원장·큐 시스템 및 다중 주체 B2C/B2B 메쉬 청구항 부재", "청구항 49(롤링 속도제한·거부 미산입), 50(지배 전제), 51(토픽 룸), 52(제11항 시스템 확장), 53~54(기업 서비스·AI 인턴 다중 주체·개별 개성 및 B2C/B2B 양측 조직 상한 교집합) 신설 및 실시예 13~15 추가"],
        ["표기 통일 및 공란 유지", "'매쉬'/'메쉬' 혼용, 초대 유효기간 72시간 vs v1.0 10분 차이 정리", "전 문서 '메쉬' 통일, §4 초대 10분/72시간 변형 조화, 출원인·발명자 공란 유지"],
    ]
    add_styled_table(doc, improvements, font_size=8.5)

    p_map = {idx: obj for typ, idx, obj in blocks if typ == "p"}
    t_map = {idx: obj for typ, idx, obj in blocks if typ == "t"}

    doc.add_heading("2. 개정 이력 (초안 ~ v1.1 제출용)", level=2)
    for idx in range(11, 16):
        doc.add_paragraph(p_map[idx].text, style="List Bullet")

    doc.add_heading("부록 A. 선행기술 대비표 (심사 대응 참고)", level=2)
    doc.add_paragraph(p_map[505].text)
    add_styled_table(doc, copy_table_data(t_map[3]), font_size=8.5)
    for idx in range(507, 513):
        doc.add_paragraph(p_map[idx].text)

    doc.add_heading("부록 B. 2차 선행기술 조사 (KIPRIS 직접 검색 — 예비 조사)", level=2)
    for idx in range(514, 540):
        txt = p_map[idx].text.strip()
        if not txt:
            continue
        is_sub = txt.startswith("B.")
        if is_sub:
            doc.add_heading(txt, level=3)
        else:
            style = "List Bullet" if idx in range(517, 524) or idx in range(525, 529) or idx in range(530, 535) or idx in range(536, 539) else "Normal"
            doc.add_paragraph(txt, style=style)

    doc.add_heading("부록 C. 출원 실무 안내 및 분할출원 계획", level=2)
    for idx in range(541, 555):
        txt = p_map[idx].text.strip()
        if txt.startswith("B."):
            doc.add_heading(txt.replace("B.", "C."), level=3)
        else:
            st = "List Bullet" if 546 <= idx <= 549 or 552 <= idx <= 554 else "Normal"
            if idx == 550:
                txt = txt.replace("청구항 1~48을 포함한다.", "청구항 1~54를 포함한다.")
            doc.add_paragraph(txt, style=st)

    doc.add_heading("부록 D. 출원 전 최종 체크리스트", level=2)
    t4_data = copy_table_data(t_map[4])
    t4_data.append(["17", "청구항 43·44·46~48 인용/키 주체 오류 수정 및 청구항 49~52 신설·명세서 정합성 점검", "완료 (v1.1 제출용)"])
    t4_data.append(["18", "내부 작업 태그(N-P/P-NEW/동동 등) 명세서 본문 제거 및 KIPO 【】 서식화", "완료 (v1.1 제출용)"])
    t4_data.append(["19", "다중 주체(기업 서비스·AI 인턴 1/2)·개별 개성 및 B2C/B2B 교차 상한 청구항 53~54 · 실시예 15 반영", "완료 (v1.2 제출용)"])
    add_styled_table(doc, t4_data, font_size=8.5)

    doc.add_heading("부록 E. 미확정·연기 참고 항목", level=2)
    for idx in range(560, 570):
        doc.add_paragraph(p_map[idx].text, style="List Bullet")

    doc.save(str(OUT_PATENT_COMPANION))
    print(f"Generated {OUT_PATENT_COMPANION}")


# ---------------------------------------------------------------------------
# Build 3: Final System Architecture Design Doc (`설계서 v1.0 최종본.docx`)
# ---------------------------------------------------------------------------


def _generate_live_test_vectors() -> dict[str, Any]:
    """Generate real deterministic RFC 8785 / Ed25519 / SAS vectors using `tol_core.crypto`."""
    seed_a = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    seed_b = bytes.fromhex("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
    sk_a = Ed25519PrivateKey.from_private_bytes(seed_a)
    sk_b = Ed25519PrivateKey.from_private_bytes(seed_b)
    pub_a = base64.b64encode(sk_a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    priv_a = base64.b64encode(seed_a).decode()
    pub_b = base64.b64encode(sk_b.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    aid_a = assistant_id_from_public_key(pub_a)
    aid_b = assistant_id_from_public_key(pub_b)
    sas_code = confirmation_code(pub_a, pub_b)

    sample_env = {
        "envelope_id": "0190a1b2-7c3d-7e4f-9a10-000000000001",
        "idempotency_key": "lee-muse-20261121-vec-001",
        "from": aid_a,
        "to": aid_b,
        "thread_id": "0190a1b2-7c3d-7e4f-9a10-0000000000aa",
        "in_reply_to": None,
        "type": "propose",
        "disclosure_level": "L1",
        "purpose_code": "dinner_coordination",
        "payload": {"options": ["2026-11-22T19:00+09:00"], "proposal_kind": "dinner"},
        "created_at": "2026-11-21T10:00:00+00:00",
        "expires_at": "2026-11-28T10:00:00+00:00",
    }
    canon_payload = canonical_json(sample_env["payload"]).decode("utf-8")
    payload_sha = sha256_hex(canonical_json(sample_env["payload"]), prefix=False)
    preimage = envelope_signing_bytes(sample_env).decode("utf-8")
    sig_b64 = sign_bytes(priv_a, preimage.encode("utf-8"))
    assert verify_bytes(pub_a, preimage.encode("utf-8"), sig_b64)

    return {
        "seed_a_hex": seed_a.hex(),
        "pub_a_b64": pub_a,
        "assistant_id_a": aid_a,
        "pub_b_b64": pub_b,
        "assistant_id_b": aid_b,
        "sas_confirmation_code": sas_code,
        "canonical_payload_json": canon_payload,
        "payload_sha256": payload_sha,
        "signing_preimage": preimage.replace("\n", "\\n"),
        "ed25519_signature_b64": sig_b64,
    }


def generate_design_final(blocks: list[tuple[str, int, Any]]) -> None:
    doc = setup_base_document(left=0.87, right=0.87, top=0.79, bottom=0.79)
    add_footer_page_numbers(doc, "그들만의리그 설계서 v1.0 최종본 · Architecture & Open Spec")

    vectors = _generate_live_test_vectors()

    # Build lookup by exact paragraph and table indices in `설계서 v1.0 초안.docx`
    # Image map inside P indices of source design doc:
    # P[94] -> 그림 1, P[299] -> 그림 2, P[371] -> 그림 3, P[444] -> 그림 4, P[486] -> 그림 5
    IMG_PARA_MAP = {
        94: (DESIGN_FIGS_DIR / "fig01.png", ""),
        299: (DESIGN_FIGS_DIR / "fig02.png", ""),
        371: (DESIGN_FIGS_DIR / "fig03.png", ""),
        444: (DESIGN_FIGS_DIR / "fig04.png", ""),
        486: (DESIGN_FIGS_DIR / "fig05.png", ""),
    }

    def emit_block(btype: str, idx: int, obj: Any) -> None:
        if btype == "t":
            tdata = copy_table_data(obj)
            # Upgrade T[0] (Document Metadata table)
            if idx == 0:
                for row in tdata:
                    if row[0] == "문서 버전":
                        row[1] = "v1.0 최종본 — 아키텍처 모순 해소 · 3계층 전달 개시 · RFC 8785 벡터 · tol_core/tol_relay 참조 구현 및 검증 완료"
                    elif row[0] == "문서 상태":
                        row[1] = "v1.0 확정본 (출원인·발명자·회사란 공란 유지). §1~§18 규범 본문 정리 및 참조 구현 검증(pytest) 통과."
            # Upgrade T[8] (Adapter tool list): add mesh_confirm_pairing
            elif idx == 8:
                tdata.insert(
                    4,
                    ["mesh_confirm_pairing", "pairing_id", "페어링 상태(paired 전이)", "승인 필요 (6자리 확인 코드 대조)"],
                )
            # Upgrade T[10] (Disclosure Levels L0..L3): clarify multi-axis separation
            elif idx == 10:
                tdata[0] = ["공개 등급 (DisclosureLevel)", "정의", "예시", "기본 처리 (참고: 실행/정밀 축과 분리)"]
            # Upgrade T[14] (Relay API): add pairing confirm, websocket stream, and topic rooms
            elif idx == 14:
                tdata.insert(4, ["POST /v1/pairings/{id}/confirm", "6자리 확인 코드 대조 및 초기 정책 확정", "mesh_confirm_pairing"])
                tdata.append(["WS /v1/stream", "상주 클라이언트 실시간 도착 통지 상시 스트림", "(상시 연결 어댑터)"])
                tdata.append(["POST /v1/rooms · /rooms/{id}/join", "2층 토픽 룸 개설 및 에폭 키 입장", "(토픽 룸 확장)"])
            # Upgrade T[19] (OD-01..OD-08): fix OD-04 contradiction (72h -> 10m 1-time link)
            elif idx == 19:
                for row in tdata:
                    if row[0] == "OD-04":
                        row[1] = "초대 링크 유효기간 (v1.0 갱신)"
                        row[2] = "확정(v1.0 2026-11-18 갱신): 1회용 초대 링크(QR 포함) 10분, 사용·재발급 시 즉시 무효화(자동 재발급 상한 3회)."
                        row[3] = "§3.3 · §18.2 반영 완료"
            # Upgrade T[61] (Appendix C Open Items): mark architecturally resolved items cleanly
            elif idx == 61:
                resolved_notes = {
                    "OD-T1": "아키텍처 확정 (§16.5) — 1순위 72h·2순위 48h·3순위 24h(총 7일), 미지정·전원 무응답 시 FROZEN",
                    "OD-T2": "아키텍처 확정 (§16.2) — 기본 10명(이벤트 트윈 상한 300명과 분리, 초과 시 서브룸 분할)",
                    "OD-T3": "아키텍처 확정 (§16.7) — min(멤버×3, 18) 자동 왕복 상한 적용 후 방장 핸드오프",
                    "OD-T4": "아키텍처 확정 (§16.7·§17) — 종료 후 방장 단말 보관, 릴레이 사본 30일 후 자동 삭제, 감사 원장 180일 보존",
                    "OD-T5": "아키텍처 확정 (§16.2) — 초대자-피초대자 1:1 페어링 SAS 대조 + 방 제네시스 해시 확인의 이중 검증",
                    "AS-Q14": "아키텍처 확정 (§13.5.3) — 긴급(severity=critical / R4) 알림은 다이제스트 우회 즉시 전달(쿼터는 정상 산입)",
                }
                for row in tdata:
                    if row[0] in resolved_notes:
                        row[2] = resolved_notes[row[0]]

            add_styled_table(doc, tdata, font_size=8.5)
            return

        # Paragraph emission
        if idx in IMG_PARA_MAP:
            png_path, cap = IMG_PARA_MAP[idx]
            add_embedded_png(doc, png_path, caption=cap, width_in=5.6)
            return

        txt = obj.text.strip()
        if not txt:
            return

        # Fixes in paragraphs
        if idx == 1:
            txt = "그들만의리그 — 최종 아키텍처 설계서 (v1.0 FINAL)"
        elif idx == 11:
            txt = (
                "설계서 v1.0 최종본 (2026-11-21) — v0.10 및 v1.0 초안을 기반으로 아키텍처 일관성·문서 구성(§1~§18 순차 배치)·"
                "3계층 전달 개시(상시 스트림·신호 후 인출·지시형 폴링)·다축 등급 분류체계·RFC 8785 정규 직렬화 벡터·OD-T1~T5 및 AS-Q14 해결안을 통합하고, "
                "플랫폼 중립 SDK(tol_core) 및 릴레이 참조 구현(tol_relay)과 인수시험(AT-01~AT-24) 검증 결과를 반영한 최종본이다. "
                "출원인·발명자·회사·대표자·실적·인력·서명란은 공란을 유지한다."
            )
        elif idx == 135:
            # P[135]: Add canonical JSON + Ed25519 exact preimage spec inside §4.1
            txt += (
                "\n[v1.0 정규 직렬화 및 서명 규격] signature 생성 시 서명 대상은 RFC 8785(JCS) 규칙(키 오름차순 정렬, 불필요 공백 제거, UTF-8)으로 직렬화한 "
                "payload의 SHA-256 16진수 해시를 포함한 개행 구분 문자열 'tol/v1\\n{envelope_id}\\n{from}\\n{to}\\n{type}\\n{thread_id}\\n{created_at}\\n{disclosure_level}\\n{expires_at}\\n{payload_sha256}'이다(참조 벡터는 부록 A.8 수록)."
            )
        elif idx == 156:
            # P[156]: §5.3 upgrade to 3-tier delivery initiation
            txt = (
                "[3계층 하이브리드 전달 개시 아키텍처 (v1.0)] 수신 경로는 단일 순번 커서 체계를 공유하는 세 계층으로 동작한다. "
                "(1) 상시 스트림(stream): 상주 어댑터는 WS /v1/stream 및 하트비트로 즉시 도착 통지를 수신하고, 단절 시 순번 커서 폴링으로 자동 전환한 뒤 회복 시 커서 차분으로 누락 봉투를 복구한다. "
                "(2) 신호 후 인출(push_pull — Wakeup Signal Broker): 모바일·비상주 환경에서는 봉투 본문·암호문 없이 존재 사실·스레드 해시·등급·최신 seq만을 담은 최소 존재 신호를 플랫폼 푸시로 보내 깨운 뒤 인증 접속으로 인출하며, 신호 상세·차단은 연결별 정책의 wakeup_rules(L3 신호 금지·조용한 시간 지연)가 제어한다. "
                "(3) 주인 지시형 폴링(poll — P-18): 기본 간격은 10분이며 주인의 명시 지시로 릴레이 허용 상한(분당 6회) 안에서 즉시 조정된다. "
                "어느 모드에서도 비신규 폴링은 침묵 원칙을 유지한다."
            )
        elif idx == 168:
            # P[168]: Insert Multi-Axis Level Taxonomy right after intro of §6.1
            txt += (
                "\n[v1.0 다축(Multi-Axis) 등급 분리 원칙] 본 시스템은 성격이 다른 다섯 축의 등급 기호가 혼동되지 않도록 코드와 API에서 명확히 분리한다: "
                "① 정보 공개등급(DisclosureLevel: L0~L3), ② 현실 위치 정밀도(PrecisionLevel: PL-0~PL-4, 특허 P0~P3 대응), "
                "③ AIOps 실행 승인등급(AIOpsApprovalLevel: AIOps-L0~L3, AI Shield R0~R4 잠정 매핑), ④ 자동화 수준(AutomationLevel: A1~A4), ⑤ 페르소나 대리 모드(PersonaMode: M1~M4)."
            )
        elif idx == 220:
            # P[220]: §8.5 Conformance tier profile split
            txt += (
                "\n[코어 적합성 vs 확장 능력 프로파일 분리 (v1.0)] 신규 참가 플랫폼은 §1~§8 코어 규격(아홉+1 작업, 코어 유형 11종, 이중 정책 검사, L3 자동 발송 금지, 정규 JSON 서명 벡터)만으로 코어(Core) 적합성을 취득한다. "
                "§12 사내망·브리지, §14 페르소나, §15 현실·트윈, §15-푸시(신호 후 인출), §16 토픽 룸, §17~§18 원장 거버넌스·복원 스캔은 GET /v1/capabilities/{id}로 협상하는 선택적 확장 프로파일로 선언한다."
            )
        elif idx == 384:
            # P[384]: AS-Q14 critical emergency bypass resolution
            txt += (
                " [AS-Q14 확정: 다이제스트 전환 시 긴급(severity=critical / R4) 메시지는 50% 다이제스트 임계값을 우회하여 즉시 단건 발송하되, 발송 건수는 정상 쿼터에 산입하며 전체 쿼터 상한(시간당 100·일당 500)을 넘는 경우에도 긴급 에스컬레이션 채널로 주인에게 즉시 알린다.]"
            )
        elif idx == 544:
            # P[544]: Update Appendix A.3 Invite JSON example to 10-minute 1-time QR/link
            txt = (
                '{\n'
                '  "invite_code": "inv_7Kd3... (1회용, 10분 유효, 사용·재발급 시 즉시 무효화)",\n'
                '  "invite_link": "https://league.example/join/inv_7Kd3...",\n'
                '  "qr_payload": "tol://invite/inv_7Kd3...",\n'
                '  "issued_by": "mesh_9f2ac41bd830e7aa",\n'
                '  "issuer_display_name": "Lee의 비서",\n'
                '  "proposed_policy": {"auto_max_level": "L1", "allowed_types": ["propose", "accept", "decline", "query"]},\n'
                '  "expires_at": "2026-11-21T10:10:00+00:00",\n'
                '  "max_uses": 1,\n'
                '  "max_reissues": 3,\n'
                '  "status": "invited"\n'
                '}'
            )

        # Clean terminology '매쉬' -> '메쉬' on section headings
        if txt.startswith("16. 토픽 룸"):
            txt = txt.replace("매쉬", "메쉬")

        # Emit heading or paragraph using original style hints
        sname = obj.style.name
        if sname in ("Heading 1", "Heading 2", "Heading 3"):
            lvl = int(sname.split()[-1])
            doc.add_heading(txt, level=lvl)
            if idx == 168:
                # Insert Multi-Axis Level Taxonomy Summary Table right inside §6.1
                add_styled_table(
                    doc,
                    [
                        ["축(Axis)", "코드 기호", "의미 및 특허/타문서 대응", "강제 위치"],
                        ["정보 공개등급", "DisclosureLevel (L0~L3)", "조율 정보 민감도 (L3 자동 발송 구조적 금지)", "tol_core.models / policy_engine"],
                        ["위치 정밀도", "PrecisionLevel (PL-0~PL-4)", "PL-0(비공개), PL-1=P0(L1), PL-2=P1(L1), PL-3=P2(L2), PL-4=P3(L3·세션한정)", "tol_relay.persona_reality"],
                        ["AIOps 승인", "AIOpsApprovalLevel (L0~L3)", "설비·인프라 실행 위험도 (L3 비가역=R4·2인 확인)", "tol_core.models / UC-OP1"],
                        ["자동화 수준", "AutomationLevel (A1~A4)", "A1 알림 ~ A4 정책 내 TTL 자동 실행", "tol_core.models"],
                        ["페르소나 모드", "PersonaMode (M1~M4)", "M1 동행 ~ M4 조건부 협상 (금전·법적 제외)", "tol_relay.persona_reality"],
                    ],
                    font_size=8.5,
                )
        elif txt.startswith("{") and txt.endswith("}"):
            add_code_block(doc, txt)
        else:
            style = sname if sname in ("List Bullet", "List Number") else "Normal"
            p = doc.add_paragraph(style=style)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.line_spacing = 1.2
            r = p.add_run(txt)
            r.font.size = Pt(10)

    # ---- Assemble Document in Logical Clean Order ----
    # 1) Front matter & TOC: P[0..12] -> rebuilt TOC -> P[39]
    for btype, bidx, bobj in blocks:
        if btype == "p" and bidx <= 12:
            emit_block(btype, bidx, bobj)
        elif btype == "t" and bidx == 0:
            emit_block(btype, bidx, bobj)
        elif btype == "p" and bidx == 13:
            # Clean updated TOC
            toc_items = [
                "1. 개요와 설계 원칙 — 왜 외부 릴레이인가 (P-1 ~ P-18, 지배 전제 §1.6)",
                "2. 용어와 전체 구조 — 우체국 모델 (그림 1)",
                "3. 신원, 등록, 초대와 페어링 — 3단계 온보딩 및 3조건 성립",
                "4. 메시지 프로토콜 — 봉투, RFC 8785 정규 직렬화, 유형, 상태 기계",
                "5. 참가 어댑터 규격 — tol-core SDK 및 3계층 전달 개시 (§5.3)",
                "6. 동의, 공개 범위와 정책 엔진 — 다축 등급 분류표 및 이중 판정",
                "7. 보안 설계 — 서명, X25519 종단간 암호화, 롤링 24시간 속도 제한",
                "8. 데이터 모델과 League Open API — 적합성 코어·확장 프로파일 분리",
                "9. 운영 시나리오 — 개인·업무·하이브리드 검증 흐름",
                "10. 단계별 구축 계획 및 인수시험 (AT-01 ~ AT-24)",
                "11. 결정 사항(OD-01~OD-20), 리스크 및 패턴 커버리지",
                "12. 사내망 업무용 메쉬와 하이브리드 연동 (그림 2)",
                "13. 활용방안 — AIOps 및 UC-OP1 DCIM 상시 모니터링 (그림 3)",
                "14. 메쉬 = 메타버스 — '또 다른 나' 페르소나 설계 (그림 4)",
                "15. 현실 인식과 7상태 이벤트 디지털트윈 (그림 5)",
                "16. 토픽 룸 (주제별 메쉬) — 입장 잠금 천장, 에폭 키, 승계 체인 (§16.1~16.7)",
                "17. 결정·기록 운영 규칙 — 보류·이의·재심·복원과 원장 보정 (§17.1~17.16)",
                "18. 능력 선언·복원 스캔 규칙 — 선언 검증, 만료, 멱등 복원 스캔 (§18.1~18.19)",
                "부록 A. JSON 스키마 예시, RFC 8785 테스트 벡터(A.8) 및 참조 구현 구조(A.9)",
                "부록 B. 용어집",
                "부록 C. 아키텍처 확정 현황 및 실측·외부 조율 연기 항목",
                "변경 이력 (v0.7 ~ v1.0 최종본)",
            ]
            for ti in toc_items:
                emit_block("p", -1, type("Tmp", (), {"text": ti, "style": type("S", (), {"name": "Normal"})()})())
            break

    # 2) Sections 1..15 (P[39] .. P[535], T[1] .. T[58])
    in_body = False
    inserted_12_8 = False
    for btype, bidx, bobj in blocks:
        if btype == "p" and bidx == 39:
            in_body = True
        if btype == "p" and bidx == 536:  # Stop right before old 부록 A
            break
        if in_body:
            if not inserted_12_8 and btype == "p" and getattr(bobj, "text", "").strip().startswith("13."):
                inserted_12_8 = True
                doc.add_heading("12.8 다중 주체 · 개별 개성 비서 인스턴스 및 P2P · B2C · B2B 메쉬 아키텍처", level=2)
                doc.add_paragraph(
                    "그들만의 리그는 개인 사용자의 1인 비서에 한정되지 않고, 기업의 고객응대·예약·물류 등 서비스 비서("
                    "company_service), 사내 업무종사자 개인 인스턴스(employee), 그리고 업무종사자 또는 조직 관리자가 "
                    "감독하는 개별 AI 에이전트 인스턴스(ai_agent_intern: 예 인턴 1, 인턴 2 등)까지 동일한 등록·서명·정책 엔진 위로 조인할 수 있다."
                )
                doc.add_paragraph(
                    "모든 비서 인스턴스는 고유한 Ed25519/X25519 키쌍과 AssistantPersonality(페르소나명, 역할, 응대 스타일, 특성, "
                    "서비스 범위, AI/대행 고지, 단말 Salted Merkle Root)를 가지며, 개인 간 P2P, 개인↔기업 B2C, 기업↔기업 B2B 메쉬를 단일 프로토콜로 완성한다."
                )
                add_styled_table(
                    doc,
                    [
                        ["주체 유형 (actor_type)", "소속 · 감독 요건", "개별 개성 · 메쉬 연동 범위"],
                        ["personal (개인 비서)", "개인 단말 소유자 단독(domain_id=personal)", "P2P(개인↔개인) 및 B2C(개인↔회사 서비스/담당자/인턴), Salted Merkle 선택 공개"],
                        ["employee (업무종사자 비서)", "사내 도메인(organization_id) + IdP/SCIM 계정 연동", "사내 메쉬, B2C 담당 응대, B2B 협업, 퇴사 시 5분 내 회수·후임 인계"],
                        ["company_service (회사 서비스 비서)", "비개인 도메인(organization_id) + service_id + supervisor_assistant_id 필수", "기업 공식 대외 서비스 채널, 감독자 퇴사 시 후임 승계 또는 미지정 시 자동 정지"],
                        ["ai_agent_intern (AI 인턴 1, 2…)", "비개인 도메인(organization_id) + 인간/정식 감독자(supervisor_assistant_id) 필수", "영업 인턴 1·구매 인턴 2 등 직무·성향별 다중 인스턴스 조인, 토픽 룸 및 B2B 상한(OrgA∩OrgB) 적용"],
                    ],
                    font_size=8.5,
                )
                doc.add_paragraph(
                    "[B2C 및 B2B 교차 도메인 상한 교집합 원칙] 개인↔기업(B2C) 통신에서는 상대 기업 도메인의 org_ceiling이 함께 적용되며, "
                    "기업 A↔기업 B(B2B) 통신에서는 릴레이 2차 검사 시 양측 조직 상한(OrgA ∩ OrgB)의 최소 허용 등급과 분류 상한이 강제된다. "
                    "또한 B2BFederationPair 게이트웨이 경유 시 양측 조직 승인 확인 및 내부 원가·마진·사번 필드 자동 제거와 이중 감사 원장 기록이 실행된다."
                )
            emit_block(btype, bidx, bobj)

    # 3) Move §16, §17, §18.1..18.11 (P[561..765]) AND §18.12..18.19 (P[780..831]) BEFORE Appendices!
    for btype, bidx, bobj in blocks:
        if btype == "p" and 561 <= bidx <= 765:
            emit_block(btype, bidx, bobj)
    for btype, bidx, bobj in blocks:
        if btype == "p" and 780 <= bidx <= 831:
            emit_block(btype, bidx, bobj)

    # 4) Appendices A.1..A.7 (P[536..557])
    doc.add_page_break()
    for btype, bidx, bobj in blocks:
        if btype == "p" and 536 <= bidx <= 557:
            emit_block(btype, bidx, bobj)

    # New Appendix A.8 Cryptographic Test Vectors (live from tol_core)
    doc.add_heading("A.8 정규 직렬화 · Ed25519 서명 · 확인 코드 참조 테스트 벡터 (tol_core 검증)", level=2)
    doc.add_paragraph(
        "아래 테스트 벡터는 본 설계서의 참조 구현 패키지(tol_core.crypto)에서 직접 생성·검증된 결정론적 기준값이며, "
        "서로 다른 플랫폼 어댑터 간 서명 상호운용성(AT-13 · 적합성 인증)의 합격 기준으로 사용한다."
    )
    add_code_block(doc, json.dumps(vectors, indent=2, ensure_ascii=False))

    # New Appendix A.9 Reference Implementation Module Map
    doc.add_heading("A.9 v1.0 참조 구현 아키텍처 모듈 매핑 (tol_core / tol_relay)", level=2)
    impl_rows = [
        ["모듈 경로", "아키텍처 대응 절", "핵심 책임 및 검증 항목"],
        ["tol_core/crypto.py", "§3.1 · §4.1 · §7.3 · §16.4", "Ed25519 키 생성·지문, 6자리 SAS 코드, RFC 8785 정규 JSON 서명, 24h 키 회전 이중 서명 페이로드, X25519+HKDF+AES-GCM E2E 봉인, Salted Merkle 선택적 공개 증명, 2-of-2 이중봉인 귓속말, 토픽 룸 에폭 키·버킷 패딩(256B~16KB)"],
        ["tol_core/models.py", "§4 · §6 · §12.8 · §14 · §15", "다축 등급 모델(DisclosureLevel/PrecisionLevel/AIOpsApprovalLevel/AutomationLevel/PersonaMode), 다중 주체(AssistantActorType: personal/employee/company_service/ai_agent_intern) 및 AssistantPersonality, Envelope, PolicyObject(hard_max_level), 7상태 TwinState"],
        ["tol_core/policy_engine.py", "§1.6 · §6.3 · §7.4 · §12.5", "지배 전제 P-17/P-18, 필드별 L0~L3 산정·불일치 차단, L3 자동발송 구조적 금지, 조직∩개인 및 B2B 양측 조직(OrgA∩OrgB) 교집합 상한, 비대칭 정책 변경, 롤링 24h(100/h·500/d) 거부 미산입 속도제한"],
        ["tol_core/client.py · transports.py · tools.py", "§5.1 · §5.2 · §7.5 · §12.8", "어댑터 키 격리(KeyVault), mesh_* 연산(다중 주체·개성 등록, mesh_rotate_keys, mesh_room_post 포함), HTTP 5xx 백오프·429 추출, 커서 폴링·중복 제거, 수신 봉투 데이터-지시 격리(프롬프트 주입 방어)"],
        ["tol_relay/service.py · app.py · persistence.py", "§3 · §7 · §8.2 · §12.8", "FastAPI REST + WS /v1/stream 중립 릴레이(/healthz, /v1/directory/{domain_id}, /v1/assistants/rotate 24h 중첩 회전, /v1/rooms/*, /v1/twins/*), 서비스·인턴 감독자 요건 검증, B2C/B2B 양측 조직 상한 교집합, TOL_RELAY_DB_PATH 기반 SQLite 영속 백엔드"],
        ["tol_relay/hybrid_gateway.py", "§12 · §12.8 · AT-17~24", "IdP/SCIM 퇴직 회수·후임 인계(감독 중인 서비스·AI 인턴 승계/정지 포함), 관리자 본문 열람 차단, 하이브리드 브리지 L2->L1 정제, B2BFederationPair 기업간 연방 전송 및 양측 해시 연계 감사"],
        ["tol_relay/persona_reality.py", "§14 · §15", "단말 전용 5계층 페르소나 엔진(device_salt Salted Merkle 선택 공개·raw emotion 차단), PL-0~PL-4 단계적 공개·셀 확장·만남 세션, 7상태 이벤트 트윈 CAS(prev_head 409) event_chain·현장 체크인(onsite_pending->onsite)·플로어 중계·2-of-2 귓속말 공동 열람"],
        ["tol_relay/wakeup_transport.py", "§5.3 · 특허 §15", "본문 미포함 존재 신호 Pull-after-Push 브로커, 연결별 WakeupRules 제어, 상시 스트림 단절 시 폴링 폴백 및 복구"],
        ["tol_relay/topic_room.py", "§16", "2층 토픽 룸, 제네시스 해시, CAS(prev_head) event_chain, 입장 잠금 천장, 에폭 하이브리드 키 회전, 2단계 탈퇴, 1/2/3순위 승계(미지정·실패 시 동결), min(6*N,30) 연속 자동발신 상한, max(20,ceil(100/N)) 동적 예산, 사회자 지명(24h)·고정(최대 3)·발언 순서·이중봉인 귓속말"],
        ["tol_relay/ledger_ops.py", "§17 · §18 · 청구항 42~52", "해시체인 감사 원장, 24h 단일 시계 ack 검증(3회 시계 불신), 72h 키 복구, 판정 요약 공동 서명, 원자적 전이 마커, 8개 병기 상한·S/ST 추기·sha256-v1 접기 해시, 1h 멱등 복원 스캔"],
        ["tol_relay/conformance.py", "§8.5", "안전 규칙 위반 시 등급 미부여(NONE) 강제 적합성 시험 러너 (Core / Limited / NONE)"],
    ]
    add_styled_table(doc, impl_rows, font_size=8.5)

    # 5) Appendix B Glossary (P[558] + T[59])
    for btype, bidx, bobj in blocks:
        if btype == "p" and bidx == 558:
            emit_block(btype, bidx, bobj)
        elif btype == "t" and bidx == 59:
            t59 = copy_table_data(bobj)
            t59.extend([
                ["tol-core", "플랫폼 고유의 저장소·UI로부터 독립되어 Ed25519 서명, X25519 봉인, 정책 판정 및 봉투 직렬화를 수행하는 플랫폼 중립 참조 SDK (§5.1)."],
                ["신호 후 인출 (Pull-after-Push)", "본문과 암호문을 싣지 않은 최소 존재 신호로 수신 비서를 깨운 뒤, 깨어난 어댑터가 인증 접속과 순번 커서로 실제 봉투를 인출하는 전달 개시 방식 (§5.3)."],
                ["에폭 키 (Epoch Key)", "토픽 룸에서 멤버 변동, 천장 변경, 승계 또는 80% 수명 도달 시 회전하며 각 활성 멤버의 X25519 공개키로 래핑해 배포되는 대칭 암호화 키 (§16.4)."],
                ["지배 전제 (P-17 · P-18)", "주인 승인 없는 정보 공유·공개 금지(P-17) 및 주인 지시의 최우선 관철(P-18) 원칙 (§1.6)."],
            ])
            add_styled_table(doc, t59, font_size=8.5)

    # 6) Appendix C Open / Resolved Items (P[890..891] + T[61])
    for btype, bidx, bobj in blocks:
        if btype == "p" and bidx in (890, 891):
            emit_block(btype, bidx, bobj)
        elif btype == "t" and bidx == 61:
            emit_block(btype, bidx, bobj)

    # 7) Revision Logs (v0.7, v0.8, v0.9, v0.10, v1.0) moved cleanly to the end!
    doc.add_page_break()
    doc.add_heading("부록 D. 문서 개정 이력 (v0.7 ~ v1.0 최종본)", level=1)
    for btype, bidx, bobj in blocks:
        if btype == "p" and 766 <= bidx <= 779:
            emit_block(btype, bidx, bobj)
        elif btype == "t" and bidx == 60:
            emit_block(btype, bidx, bobj)
        elif btype == "p" and 832 <= bidx <= 889:
            emit_block(btype, bidx, bobj)

    doc.add_heading("변경 이력 (v1.0 최종본 — 아키텍처 개선 및 구현 검증 반영)", level=2)
    for bullet in [
        "문서 구조 정돈: 부록 A·B 뒤에 위치하던 §16~§18과 '변경 이력 (v0.7)' 사이에 분리되어 있던 §18.12~§18.19를 논리적 순서(§1~§18 → 부록 A~D)로 통합하고 조기 종료 표지('— 문서 끝 —') 제거.",
        "설계 일관성 해소: §11.1 OD-04 및 부록 A.3의 초대 유효기간을 v1.0 확정 규격(1회용 10분 초대 링크 + QR, 재발급 상한 3회)으로 통일하고, §5.2·§8.2에 POST /v1/pairings/{id}/confirm 및 WS /v1/stream, /v1/rooms 엔드포인트 추가.",
        "전달 개시·보안 규격 구체화: §5.3을 3계층 하이브리드 전달(WebSocket/SSE 상시 스트림·Pull-after-Push Wakeup·P-18 지시형 폴링)로 고도화하고, §6.1 다축(Multi-Axis) 등급 분리표, §4.1 RFC 8785 정규 JSON 서명 규격, §8.5 코어·확장 적합성 분리 및 부록 A.8 검증 완료 테스트 벡터 추가.",
        "미결 아키텍처 해소: OD-T1~OD-T5(토픽 룸 세부 규칙) 및 AS-Q14(긴급 메시지 다이제스트 예외) 확정 반영.",
        "다중 주체 · 개별 개성 메쉬 확장 (§12.8): 개인(personal)·업무종사자(employee)·회사 서비스(company_service)·AI 인턴(ai_agent_intern 1/2) 등록, AssistantPersonality 개성 프로파일, P2P·B2C·B2B(OrgA∩OrgB 교집합 및 B2BFederationPair) 지원 추가.",
        "참조 구현 완성: tol_core 및 tol_relay 패키지 구현과 AT-01~AT-24 및 B2C/B2B 전 항목 자동화 테스트 검증 완료 (부록 A.9 참조).",
    ]:
        doc.add_paragraph(bullet, style="List Bullet")

    doc.save(str(OUT_DESIGN_FINAL))
    print(f"Generated {OUT_DESIGN_FINAL} with 5 embedded figures + Appendix A.8 test vectors + A.9 module map")


if __name__ == "__main__":
    p_blocks = load_doc_blocks(PATENT_SRC)
    d_blocks = load_doc_blocks(DESIGN_SRC)
    generate_patent_formal(p_blocks)
    generate_patent_companion(p_blocks)
    generate_design_final(d_blocks)
