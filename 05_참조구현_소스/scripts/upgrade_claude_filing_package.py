"""Upgrade and clean Claude's Core + 4-Divisional Patent Filing Package (`claude/`).

Applies 6 technical/legal & KIPO e-filing fixes idempotently:
1. Scrubs leftover internal working-draft tag `ET-387` in `특허출원 명세서 (코어 본출원).docx` (`P` at §14.3)
   and harmonizes `completed -> frozen` transition prose (§14.4).
2. Completes missing Topic Room terms in `1. 용어의 정의` (Table 0), reference numerals `1000..1070`
   in `【부호의 설명】` (Table 1), inserts `실시예 13` (Topic Room + Dual-Sealed Whisper) and `실시예 14`
   (Rolling 24h Rate Limit + Dominant Owner Override P-18), and renumbers `【0001】..【0267】` sequentially.
3. Adds 3 missing core dependent claims (`【청구항 35】..【청구항 37】`: Rolling 24h Rate Limit,
   Single Notification Queue Pre-Marker Recovery & Ledger Chain Cap, Dominant Owner Override).
4. Merges Event Twin dependent Claims 7–9 (from `추가청구항_토픽룸·방규칙_초안.docx` Part 3) into
   `분할3_현실연동_청구범위.docx` (Claims 1–9).
5. Materializes standalone `분할4_토픽룸·방규칙_청구범위.docx` (Claims 1–14 from Part 2 of
   `추가청구항_토픽룸·방규칙_초안.docx`) and updates `추가청구항_토픽룸·방규칙_초안.docx` status banner.
6. Prunes all unreferenced orphan `word/media/*` files across every `.docx` in `claude/`
   (Core keeps strictly 15 figures `도 1..도 15`; Divisionals 1–4 carry 0 orphan media).
"""

from __future__ import annotations

import os
import re
import zipfile
from pathlib import Path

import docx
from docx.oxml import OxmlElement
from docx.shared import Pt
from lxml import etree

ROOT = Path(__file__).resolve().parent.parent
CLAUDE_DIR = ROOT / "claude"

CORE_DOCX = CLAUDE_DIR / "특허출원 명세서 (코어 본출원).docx"
DIV1_DOCX = CLAUDE_DIR / "분할1_업무·하이브리드_청구범위.docx"
DIV2_DOCX = CLAUDE_DIR / "분할2_페르소나_청구범위.docx"
DIV3_DOCX = CLAUDE_DIR / "분할3_현실연동_청구범위.docx"
DIV4_DOCX = CLAUDE_DIR / "분할4_토픽룸·방규칙_청구범위.docx"
ADD_DRAFT_DOCX = CLAUDE_DIR / "추가청구항_토픽룸·방규칙_초안.docx"


def _set_run_style(run, *, bold: bool = False, size_pt: float | None = None, font_name: str = "맑은 고딕") -> None:
    run.bold = bold
    run.font.name = font_name
    if size_pt is not None:
        run.font.size = Pt(size_pt)


def _prune_orphan_docx_media(docx_path: Path) -> tuple[int, int]:
    """Remove any `word/media/*` ZIP entries and rels not referenced in XML parts."""
    tmp_path = docx_path.with_suffix(".docx.tmp")
    with zipfile.ZipFile(docx_path, "r") as zin:
        xml_contents: dict[str, bytes] = {
            name: zin.read(name) for name in zin.namelist() if name.startswith("word/") and name.endswith(".xml")
        }

        referenced_rids_by_part: dict[str, set[str]] = {}
        r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        for part_name, raw_xml in xml_contents.items():
            tree = etree.fromstring(raw_xml)
            rids: set[str] = set()
            for el in tree.iter():
                for attr_name in (f"{{{r_ns}}}embed", f"{{{r_ns}}}link", f"{{{r_ns}}}id"):
                    val = el.get(attr_name)
                    if val:
                        rids.add(val)
            referenced_rids_by_part[part_name] = rids

        kept_media: set[str] = set()
        updated_rels: dict[str, bytes] = {}
        for name in zin.namelist():
            if not (name.startswith("word/_rels/") and name.endswith(".rels")):
                continue
            owner_xml = "word/" + name[len("word/_rels/") : -len(".rels")]
            active_rids = referenced_rids_by_part.get(owner_xml, set())
            rels_tree = etree.fromstring(zin.read(name))
            changed = False
            for rel in list(rels_tree):
                rtype = rel.get("Type", "")
                rid = rel.get("Id", "")
                target = rel.get("Target", "")
                is_image_rel = rtype.endswith("/image") or target.startswith("media/")
                if is_image_rel:
                    if rid not in active_rids and owner_xml in xml_contents:
                        rels_tree.remove(rel)
                        changed = True
                    else:
                        norm_target = target if target.startswith("word/") else f"word/{target.lstrip('/')}"
                        kept_media.add(norm_target)
            if changed:
                updated_rels[name] = etree.tostring(rels_tree, xml_declaration=True, encoding="UTF-8", standalone="yes")

        before_media = sum(1 for n in zin.namelist() if n.startswith("word/media/"))
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                if item.filename.startswith("word/media/") and item.filename not in kept_media:
                    continue
                if item.filename in updated_rels:
                    zout.writestr(item, updated_rels[item.filename])
                elif item.filename == "[Content_Types].xml":
                    ct_tree = etree.fromstring(zin.read(item.filename))
                    for ov in list(ct_tree):
                        pn = (ov.get("PartName") or "").lstrip("/")
                        if pn.startswith("word/media/") and pn not in kept_media:
                            ct_tree.remove(ov)
                    zout.writestr(
                        item,
                        etree.tostring(ct_tree, xml_declaration=True, encoding="UTF-8", standalone="yes"),
                    )
                else:
                    zout.writestr(item, zin.read(item.filename))

    os.replace(tmp_path, docx_path)
    return before_media, len(kept_media)


def _append_table_rows_if_missing(tbl, rows: list[tuple[str, str]]) -> None:
    existing_keys = {r.cells[0].text.strip() for r in tbl.rows}
    for col0, col1 in rows:
        if col0 in existing_keys:
            continue
        new_row = tbl.add_row()
        for c_idx, txt in enumerate((col0, col1)):
            p = new_row.cells[c_idx].paragraphs[0]
            p.text = ""
            r = p.add_run(txt)
            r.font.name = "맑은 고딕"
            r.font.size = Pt(9.5)


def _renumber_core_paragraphs(doc: docx.Document) -> int:
    num = 0
    for p in doc.paragraphs:
        if p.text.strip().startswith("【부호의 설명】"):
            break
        m = re.match(r"^【\d{4}】\s*(.*)$", p.text.strip())
        if not m:
            continue
        num += 1
        body = m.group(1)
        was_bold = bool(p.runs and p.runs[0].bold)
        sz = p.runs[0].font.size if p.runs else Pt(10.5)
        p.text = ""
        run = p.add_run(f"【{num:04d}】 {body}")
        run.bold = was_bold
        run.font.name = "맑은 고딕"
        if sz is not None:
            run.font.size = sz
    return num


def _remove_paragraph_element(p) -> None:
    el = p._element
    parent = el.getparent()
    if parent is not None:
        parent.remove(el)


def upgrade_core_spec() -> dict[str, int]:
    doc = docx.Document(str(CORE_DOCX))

    # 1. Remove ET-387 internal tag & harmonize frozen completion wording
    for p in doc.paragraphs:
        if "ET-387" in p.text:
            cleaned = p.text.replace(
                " 발언 가중치의 표시 계층 배치와 동결의 전이 조건 배치는 ET-387 합의에 따른 것이다.",
                "",
            )
            p.text = ""
            r = p.add_run(cleaned)
            _set_run_style(r, bold=False, size_pt=10.5)
        elif "이벤트가 종료되면 트윈은 completed로 전이하고(S850)" in p.text:
            updated = p.text.replace(
                "이벤트가 종료되면 트윈은 completed로 전이하고(S850)",
                "이벤트가 종료되면 트윈은 completed(종료) 상태로 전이된 뒤 읽기 전용의 frozen(동결) 상태로 전이하고(S850)",
            )
            p.text = ""
            r = p.add_run(updated)
            _set_run_style(r, bold=False, size_pt=10.5)

    # 2. Enrich Definitions (Table 0) & Reference Numerals (Table 1)
    _append_table_rows_if_missing(
        doc.tables[0],
        [
            (
                "토픽 룸 (topic room)",
                "1:1 페어링 위에 얹는 다자 논의 공간. 멤버 자격은 방장 에이전트와의 동의형 페어링에 근거하고, 각 멤버는 주인이 잠근 천장(ceiling) 이하의 등급만 자동 발신할 수 있다.",
            ),
            (
                "봉인 발신자 (sealed sender)",
                "토픽 룸 귓속말에서 발신자 식별자를 릴레이 서버의 공개키와 방장의 공개키로 이중 봉인하여, 수신자에게만 발신자를 알리고 방 기록에는 평문 발신자를 남기지 않는 익명화 구조.",
            ),
            (
                "사건 사슬 (event chain)",
                "토픽 룸의 제어 사건(생성·초대·참가·키 교체·탈퇴·승계 등)을 직전 사건 해시와 정규 직렬화하여 해시로 연결한 변조 검증 가능 사슬.",
            ),
            (
                "다중 주체 비서 인스턴스 (multi-actor assistant instance)",
                "개인 단말의 개인 주체뿐 아니라 기업의 업무종사자 주체, 기업의 대외 서비스 담당 비서 주체 및 감독자 하에 직무·성향별로 복수 생성되는 인공지능 인턴 에이전트 인스턴스(예: 인턴 1, 인턴 2)를 포괄하는 메쉬 참가 주체 구분.",
            ),
            (
                "개별 개성 프로파일 (individualized personality profile)",
                "각 비서 에이전트 인스턴스가 보유하는 페르소나 명칭, 직무 역할, 응대 스타일·특성, 서비스 범위, 대행 고지 표시 및 단말 머클 루트 해시를 포함하는 개별화 메타데이터.",
            ),
        ],
    )
    _append_table_rows_if_missing(
        doc.tables[1],
        [
            ("1000", "토픽 룸 관리부"),
            ("1010", "방 객체"),
            ("1020", "사건 사슬"),
            ("1030", "방 키 묶음"),
            ("1040", "천장 검사부"),
            ("1050", "귓속말 처리부"),
            ("1060", "공동 개봉부"),
            ("1070", "왕복 계수부"),
        ],
    )

    # 3. Insert Examples 13 & 14 idempotently before "18. 변형예"
    full_text = "\n".join(p.text for p in doc.paragraphs)
    if "실시예 13 — 토픽 룸" not in full_text:
        anchor_18 = next(p for p in doc.paragraphs if "18. 변형예" in p.text)

        ex13_h = anchor_18.insert_paragraph_before("")
        r = ex13_h.add_run("【0242】 실시예 13 — 토픽 룸 개설, 천장 잠금 및 귓속말 공동 개봉")
        _set_run_style(r, bold=True, size_pt=11)

        ex13_b = anchor_18.insert_paragraph_before("")
        r = ex13_b.add_run(
            "【0243】 주인 갑의 비서 A는 지인 을의 비서 B 및 병의 비서 C와 각각 1:1 동의형 페어링을 성립한 상태에서, "
            "주제의 정규 직렬화 해시를 실은 서명 생성 사건을 릴레이 서버의 토픽 룸 관리부(1000)에 보내 토픽 룸을 개설한다. "
            "을과 병은 각자 비서 A와의 1:1 페어링 확인과 확인 코드 대조를 거쳐 참가하며, 을의 주인은 참가 사건에서 자신의 천장을 "
            "L1으로 잠근다. 방장 A는 랜덤 방 키를 B와 C의 공개키로 각각 봉인한 세대 1 키 묶음을 배포한다. 이후 비서 B가 L2 등급의 "
            "세부 일정을 발신하려 하면, 천장 검사부(1040)는 암호문을 열지 않고 매니페스트만으로 천장 초과를 판정하여 을의 주인 승인 증명이 "
            "없으면 저장을 거부한다. 한편 비서 B가 비서 C에게 보낸 귓속말이 부적절하여 병의 주인이 신고하면, 방장 A와 릴레이 서버의 "
            "공동 개봉부(1060)가 이중 봉인된 발신자의 외층과 내층을 순서대로 열고 저장된 발신자 태그와 대조하여 발신자를 확정한다."
        )
        _set_run_style(r, bold=False, size_pt=10.5)

        ex14_h = anchor_18.insert_paragraph_before("")
        r = ex14_h.add_run("【0244】 실시예 14 — 롤링 24시간 속도 제한 및 주인 지시 최우선 적용")
        _set_run_style(r, bold=True, size_pt=11)

        ex14_b = anchor_18.insert_paragraph_before("")
        r = ex14_b.add_run(
            "【0245】 조율 도중 비서 A의 발신량이 릴레이 수신 시각 기준 롤링 1시간(예: 100건) 또는 롤링 24시간(예: 500건) 한도에 "
            "도달하면, 릴레이의 속도 제한 처리는 초과 봉투를 거부하고 다음 발송 가능 예상 시각(next_available_at)과 발송 식별자(send_id)를 "
            "반환하되, 거부된 시도는 발송량 집계에 산입하지 않으며 자동 대기열 발송을 수행하지 않는다. 한편 조율 도중 주인 갑이 "
            "해당 스레드의 즉각 중단 또는 폴링 주기의 변경을 명하는 주인 지시를 입력하면, 어댑터와 릴레이는 에이전트 간 자동 조율 및 "
            "연결별 정책 기본값에 우선하여 즉시 해당 스레드의 자동 발송을 차단하거나 수신 주기를 변경하고 그 결과를 감사 기록에 남긴다."
        )
        _set_run_style(r, bold=False, size_pt=10.5)

    if "실시예 15 — 다중 주체" not in full_text:
        anchor_18 = next(p for p in doc.paragraphs if "18. 변형예" in p.text)
        ex15_h = anchor_18.insert_paragraph_before("")
        r = ex15_h.add_run("【0246】 실시예 15 — 다중 주체(기업 서비스 · 업무종사자 · 개별 AI 인턴) 개성 조인 및 개인-기업 · 기업-기업 메쉬")
        _set_run_style(r, bold=True, size_pt=11)

        ex15_b = anchor_18.insert_paragraph_before("")
        r = ex15_b.add_run(
            "【0247】 릴레이 서버는 개인 주체 에이전트 외에도 기업의 업무종사자 에이전트, 기업 서비스 담당 비서 에이전트 및 동일 조직 내 직무·성향별로 복수 생성된 제1·제2 인공지능 인턴 에이전트 인스턴스(예: 영업 응대 인턴 1, 구매 지원 인턴 2)를 수용한다. "
            "각 비서 에이전트 인스턴스는 고유 키쌍 및 개별 개성 프로파일(페르소나 명칭, 역할, 응대 스타일·특성, 서비스 범위 및 대행 고지)을 구비하며, 기업 서비스 주체 및 인공지능 인턴 에이전트는 비개인 조직 도메인 및 책임 감독자 에이전트의 바인딩이 검증될 때만 등록된다. "
            "감독자 에이전트의 퇴사 또는 자격 상실 시 사전 지정된 후임 감독자에게 피감독 서비스·인턴의 감독권이 자동 승계되거나 후임 미지정 시 피감독 인스턴스도 연동 정지된다. "
            "개인-기업(B2C) 또는 기업-기업(B2B) 교차 도메인 조율 시 릴레이 서버는 양측 조직 상한 정책의 교집합을 2차 판정에 강제하며, 기업 간 연방 게이트웨이는 양측 조직 승인 확인 후 내부 원가·사번 필드를 제거하고 양 도메인 감사 기록을 해시 연계한다."
        )
        _set_run_style(r, bold=False, size_pt=10.5)

    total_numbered = _renumber_core_paragraphs(doc)

    # 4. Append Core Claims 35..37 idempotently right before the Summary page break
    if not any(p.text.strip() == "【청구항 35】" for p in doc.paragraphs):
        paras = doc.paragraphs
        idx_sum = next(i for i, p in enumerate(paras) if p.text.strip() == "【요약서】")
        anchor_summary = paras[idx_sum]
        break_p = paras[idx_sum - 1]
        insert_target = break_p if (not break_p.text.strip() and "w:br" in break_p._p.xml) else anchor_summary

        core_extra_claims = [
            (
                35,
                "제1항에 있어서, 상기 릴레이 서버는 상기 (d) 단계의 2차 판정에서 각 페어링의 발송량을 상기 릴레이 서버의 수신 시각을 기준으로 하는 "
                "롤링(rolling) 시간당 제1 상한 및 롤링 24시간당 제2 상한과 대조하여, 상기 상한에 도달한 봉투를 거부하는 경우 거부 응답에 "
                "다음 발송 가능 예상 시각 및 발송 식별자를 포함시켜 반환하되, 상기 거부된 시도는 상기 발송량 집계에 산입하지 아니하며, "
                "상기 거부된 봉투에 대하여 상기 상한 해제를 기다리는 자동 대기열 발송을 수행하지 않는 것을 특징으로 하는 방법.",
            ),
            (
                36,
                "제1항에 있어서, 상기 릴레이 서버는, 미확인 통지를 단일 큐로 관리하고 큐 항목의 상태 변경과 그에 따른 통지 봉투의 발송을 "
                "하나의 원장 기록 배치로 원자적으로 기록하되 상기 배치의 기록에 앞서 전이 마커를 선기록하여 재시작 시 미완 전이를 복구하는 "
                "큐 관리 처리; 및 상기 추가 전용 감사 기록에서 정정 또는 보류의 연쇄에 연쇄 식별자와 차수를 부여하여 소정 차수 상한에 도달하면 "
                "주인의 명시 결정 기록이 있을 때까지 후속 차수를 보류하고, 후속 기록이 인용하는 선행 기록의 보존 기간이 상기 후속 기록의 보존 "
                "만료일보다 짧아지지 않도록 자동 연장하는 원장 보존 처리를 더 수행하는 것을 특징으로 하는 방법.",
            ),
            (
                37,
                "제1항에 있어서, 상기 페어링이 성립된 스레드의 조율 도중 또는 대기 중, 상기 제1 개인비서 에이전트 또는 제2 개인비서 에이전트의 "
                "주인 단말로부터 스레드 즉각 중단 또는 수신 주기 변경을 명하는 주인 지시가 입력되면, 상기 어댑터 및 상기 릴레이 서버의 정책 판정은 "
                "에이전트 간 자동 조율, 상기 연결별 정책 객체의 기본값 및 자동 동작 규칙에 우선하여 해당 스레드에서의 추가 자동 발송을 즉시 "
                "차단하거나 수신 주기를 허용 범위 내에서 즉시 변경하고, 그 지시 적용 이력을 상기 추가 전용 감사 기록에 남기는 것을 특징으로 하는 방법.",
            ),
        ]
        for c_num, c_body in core_extra_claims:
            hp = insert_target.insert_paragraph_before("")
            hr = hp.add_run(f"【청구항 {c_num}】")
            _set_run_style(hr, bold=True, size_pt=11)

            bp = insert_target.insert_paragraph_before("")
            br = bp.add_run(c_body)
            _set_run_style(br, bold=False, size_pt=10.5)

    if not any(p.text.strip() == "【청구항 38】" for p in doc.paragraphs):
        paras = doc.paragraphs
        idx_sum = next(i for i, p in enumerate(paras) if p.text.strip() == "【요약서】")
        anchor_summary = paras[idx_sum]
        break_p = paras[idx_sum - 1]
        insert_target = break_p if (not break_p.text.strip() and "w:br" in break_p._p.xml) else anchor_summary

        hp = insert_target.insert_paragraph_before("")
        _set_run_style(hp.add_run("【청구항 38】"), bold=True, size_pt=11)
        bp = insert_target.insert_paragraph_before("")
        _set_run_style(
            bp.add_run(
                "제1항에 있어서, 상기 에이전트들은 개인 사용자 단말의 개인 주체, 기업의 업무종사자 주체, 기업의 대외 서비스를 대리하는 기업 서비스 주체 "
                "및 동일 조직 내에서 직무·성향별로 복수 생성되어 개별 개성 프로파일을 구비하는 인공지능 인턴 주체를 포함하고; "
                "상기 릴레이 서버는 기업 서비스 주체 또는 인공지능 인턴 주체의 등록 시 비개인 조직 도메인 식별자와 책임 감독자 에이전트 식별자의 바인딩을 검증하며, "
                "개인 주체와 기업 주체 간 조율 또는 서로 다른 기업 도메인에 속한 기업 주체 간 조율 시 송신 측과 수신 측 조직 상한 정책의 교집합을 적용하여 "
                "개인-개인, 개인-기업 및 기업-기업 메쉬 중계를 단일 프로토콜로 수행하는 것을 특징으로 하는 방법."
            ),
            bold=False,
            size_pt=10.5,
        )

    doc.save(str(CORE_DOCX))
    before_m, after_m = _prune_orphan_docx_media(CORE_DOCX)
    return {"numbered_paragraphs": total_numbered, "media_before": before_m, "media_after": after_m}


def _extract_claims_from_draft(section_prefix: str, stop_prefix: str | None) -> list[tuple[str, str]]:
    draft = docx.Document(str(ADD_DRAFT_DOCX))
    in_sec = False
    claims: list[tuple[str, str]] = []
    cur_label: str | None = None
    for p in draft.paragraphs:
        t = p.text.strip()
        if not t:
            continue
        if t.startswith(section_prefix):
            in_sec = True
            continue
        if stop_prefix and t.startswith(stop_prefix) and in_sec:
            break
        if not in_sec:
            continue
        if re.match(r"^【청구항 \d+】$", t):
            cur_label = t
        elif cur_label is not None:
            claims.append((cur_label, t))
            cur_label = None
    return claims


def upgrade_divisional_docs() -> dict[str, tuple[int, int]]:
    results: dict[str, tuple[int, int]] = {}

    # Merge Part 3 Event Twin Claims 7..9 into 분할3_현실연동_청구범위.docx
    twin_extra = _extract_claims_from_draft("제3부.", "제4부.")
    assert len(twin_extra) == 3, f"Expected 3 Event Twin claims, got {len(twin_extra)}"

    doc3 = docx.Document(str(DIV3_DOCX))
    doc3.paragraphs[1].text = ""
    r_sub = doc3.paragraphs[1].add_run(
        "원출원(코어 본출원) 명세서의 발명의 설명·도면을 그대로 쓰고, 청구범위만 아래로 한다"
        "(위치 단계적 공개·이벤트 트윈 독립항 및 종속항 제1–9항, 동시 상태 전이 충돌 해소·사회자·트윈 귓속말 포함). "
        "분할출원의 가능 시기와 절차는 변리사와 확인한다. 이 문서는 법률 의견이 아니다."
    )
    _set_run_style(r_sub, bold=False)

    existing3 = {p.text.strip() for p in doc3.paragraphs}
    for label, body in twin_extra:
        if label in existing3:
            continue
        hp = doc3.add_paragraph()
        _set_run_style(hp.add_run(label), bold=True)
        bp = doc3.add_paragraph()
        _set_run_style(bp.add_run(body), bold=False)
    doc3.save(str(DIV3_DOCX))

    # Clean subtitle draft tag phrasing cleanly in 분할1 & 분할2
    doc1 = docx.Document(str(DIV1_DOCX))
    doc1.paragraphs[1].text = ""
    _set_run_style(
        doc1.paragraphs[1].add_run(
            "원출원(코어 본출원) 명세서의 발명의 설명·도면을 그대로 쓰고, 청구범위만 아래로 한다"
            "(폐쇄 사내망 업무용 메쉬·SCIM 퇴사 회수·하이브리드 경계 게이트웨이·기업 서비스/AI 인턴 다중 주체 및 기업 간 메쉬 제1–10항). "
            "분할출원의 가능 시기와 절차는 변리사와 확인한다. 이 문서는 법률 의견이 아니다."
        ),
        bold=False,
    )
    existing1 = {p.text.strip() for p in doc1.paragraphs}
    for label, body in (
        (
            "【청구항 9】",
            "제1항에 있어서, 상기 사내 릴레이는 기업의 대외 서비스를 담당하는 기업 서비스 주체 에이전트 및 직무·성향별로 복수 인스턴스화된 인공지능 인턴 에이전트에 대하여 "
            "비개인 조직 도메인 식별자 및 인간 또는 정식 구성원인 감독자 에이전트 식별자와의 바인딩이 확인될 때만 등록을 허용하고, "
            "상기 감독자 에이전트에 대하여 상기 퇴직 또는 자격 상실 사건이 수신된 경우 후임 감독자가 지정되어 있으면 피감독 서비스·인턴 에이전트의 감독권을 승계하며 "
            "후임 감독자가 지정되어 있지 않으면 해당 피감독 서비스·인턴 에이전트의 서명 키 및 페어링을 연동하여 정지시키는 것을 특징으로 하는 방법.",
        ),
        (
            "【청구항 10】",
            "제1항 또는 제7항에 있어서, 제1 조직 도메인의 업무종사자·기업 서비스 또는 인공지능 인턴 에이전트와 제2 조직 도메인의 업무종사자·기업 서비스 또는 인공지능 인턴 에이전트 간의 기업 간(B2B) 조율 시, "
            "상기 릴레이 및 기업 간 연방 게이트웨이는 양측 조직 상한 정책의 교집합으로부터 최소 허용 공개등급 및 최소 정보 분류등급 상한을 강제하고, "
            "양측 조직 승인이 확인된 경우에 한하여 내부 원가 및 사번 필드를 제거한 정제 봉투를 전달하며 원본 해시와 정제 해시를 양측 감사 기록에 연계하는 것을 특징으로 하는 방법.",
        ),
    ):
        if label not in existing1:
            _set_run_style(doc1.add_paragraph().add_run(label), bold=True)
            _set_run_style(doc1.add_paragraph().add_run(body), bold=False)
    doc1.save(str(DIV1_DOCX))

    doc2 = docx.Document(str(DIV2_DOCX))
    doc2.paragraphs[1].text = ""
    _set_run_style(
        doc2.paragraphs[1].add_run(
            "원출원(코어 본출원) 명세서의 발명의 설명·도면을 그대로 쓰고, 청구범위만 아래로 한다"
            "(단말 로컬 배타 보관·머클 포함 증명·신뢰도 게이트·위임 범위 행렬·개인/기업서비스/AI 인턴 개별 개성 프로파일 제1–10항). "
            "분할출원의 가능 시기와 절차는 변리사와 확인한다. 이 문서는 법률 의견이 아니다."
        ),
        bold=False,
    )
    existing2 = {p.text.strip() for p in doc2.paragraphs}
    if "【청구항 10】" not in existing2:
        _set_run_style(doc2.add_paragraph().add_run("【청구항 10】"), bold=True)
        _set_run_style(
            doc2.add_paragraph().add_run(
                "제1항에 있어서, 상기 대행 에이전트는 개인 비서 에이전트, 기업 서비스 담당 비서 에이전트 또는 감독자 하에 직무·성향별로 개별화된 인공지능 인턴 에이전트 인스턴스를 포함하며, "
                "각 인스턴스는 페르소나 명칭, 역할, 응대 스타일·특성, 서비스 범위 및 대행·인공지능 고지 표시를 포함하는 개별 개성 프로파일과 단말 머클 루트 해시를 구비하여 "
                "개인 간, 개인-기업 간 및 기업 간 메쉬 조율 시에도 원문 프로파일 업로드 없이 일관된 개성 표현과 선택적 속성 검증을 제공하는 것을 특징으로 하는 방법."
            ),
            bold=False,
        )
    doc2.save(str(DIV2_DOCX))

    # Materialize standalone 분할4_토픽룸·방규칙_청구범위.docx cleanly from Part 2 of 추가청구항
    topic_claims = _extract_claims_from_draft("제2부.", "제3부.")
    assert len(topic_claims) == 14, f"Expected 14 Topic Room claims, got {len(topic_claims)}"

    # Clone page margins/styles from a clean docx
    doc4 = docx.Document()
    sec4 = doc4.sections[0]
    sec4.page_width = doc1.sections[0].page_width
    sec4.page_height = doc1.sections[0].page_height
    sec4.left_margin = doc1.sections[0].left_margin
    sec4.right_margin = doc1.sections[0].right_margin
    sec4.top_margin = doc1.sections[0].top_margin
    sec4.bottom_margin = doc1.sections[0].bottom_margin

    p_title = doc4.add_paragraph()
    _set_run_style(p_title.add_run("분할출원용 청구범위 — 토픽 룸과 다자 논의 방 규칙"), bold=True, size_pt=13)
    p_desc = doc4.add_paragraph()
    _set_run_style(
        p_desc.add_run(
            "원출원(코어 본출원) 명세서의 발명의 설명(제16절 토픽 룸, 실시예 13, 부호 1000–1070)·도면(도 14, 도 15)을 그대로 쓰고, "
            "청구범위만 아래로 한다(릴레이 중계 방법 제1–11항, 에이전트 참여 방법 제12항, 릴레이 서버 제13항, 기록매체 제14항). "
            "분할출원의 가능 시기와 절차는 변리사와 확인한다. 이 문서는 법률 의견이 아니다."
        ),
        bold=False,
    )
    p_hdr = doc4.add_paragraph()
    _set_run_style(p_hdr.add_run("【청구범위】"), bold=True)
    for label, body in topic_claims:
        hp = doc4.add_paragraph()
        _set_run_style(hp.add_run(label), bold=True)
        bp = doc4.add_paragraph()
        _set_run_style(bp.add_run(body), bold=False)
    doc4.save(str(DIV4_DOCX))

    # Update status banner in 추가청구항_토픽룸·방규칙_초안.docx so provenance is clear
    add_doc = docx.Document(str(ADD_DRAFT_DOCX))
    target_notice = "[반영 완료] 제1부 근거 단락·도면·부호 1000–1070·실시예 13은 '특허출원 명세서 (코어 본출원).docx'에, 제2부는 '분할4_토픽룸·방규칙_청구범위.docx'에, 제3부는 '분할3_현실연동_청구범위.docx'에 각각 병합 완료."
    if target_notice not in add_doc.paragraphs[2].text:
        p_n = add_doc.paragraphs[2]
        p_n.text = ""
        _set_run_style(p_n.add_run(target_notice), bold=True)
        add_doc.save(str(ADD_DRAFT_DOCX))

    for pth in (DIV1_DOCX, DIV2_DOCX, DIV3_DOCX, DIV4_DOCX):
        results[pth.name] = _prune_orphan_docx_media(pth)
    return results


def _extract_pure_claims(claims_docx_path: Path) -> list[tuple[str, str]]:
    """Extract only `(【청구항 N】, body)` pairs after `【청구범위】`, excluding practitioner memos."""
    doc = docx.Document(str(claims_docx_path))
    in_claims = False
    cur_label: str | None = None
    out: list[tuple[str, str]] = []
    for p in doc.paragraphs:
        t = p.text.strip()
        if not t:
            continue
        if t == "【청구범위】":
            in_claims = True
            continue
        if not in_claims:
            continue
        if re.match(r"^【청구항 \d+】$", t):
            cur_label = t
        elif cur_label is not None:
            out.append((cur_label, t))
            cur_label = None
    return out


def build_full_divisional_specs() -> dict[str, int]:
    """Clone upgraded Core Parent Spec and replace Title/Claims/Abstract/RepFig for each Divisional 1–4."""
    specs = [
        (
            DIV1_DOCX,
            CLAUDE_DIR / "특허출원 명세서 (분할1_업무·하이브리드_완전체).docx",
            "폐쇄 사내망 업무용 비서 에이전트 간 조율 중계 및 하이브리드 도메인 게이트웨이 연동 방법과 장치 "
            "{METHOD AND APPARATUS FOR INTRANET ASSISTANT AGENT COORDINATION RELAY AND HYBRID DOMAIN GATEWAY INTERWORKING}",
            "조직의 폐쇄 사내망 안에서 실행되는 업무용 비서 에이전트 사이의 조율을 중계하고 개인 도메인과 업무 도메인을 연동하는 방법 및 장치가 개시된다. "
            "업무용 비서 에이전트는 조직 신원 제공자로부터 구성원 신원이 확인된 경우에만 공개키 파생 식별자를 사내 릴레이에 등록하며, "
            "퇴직 또는 자격 상실 사건 수신 시 키 폐기, 페어링 해제, 스레드 인계 및 외부 허용 목록 제거가 자동 수행된다. "
            "조직 상한 정책과 개인 정책의 교집합으로 유효 정책을 산출하여 1·2차 판정하되 조직 상한 및 소정 정보 분류등급 초과 봉투는 구성원 승인이 있어도 거부한다. "
            "또한 개인 도메인과 업무 도메인 사이의 하이브리드 게이트웨이는 상호 서명 챌린지에 의한 자기 연결에 대해 방향별 비대칭 경계 판정과 필드 제거·일반화 정제를 수행하고, "
            "본문 노출 없이 원본 해시와 정제 해시를 양 도메인 감사 기록에 연계한다.",
            "도 7",
        ),
        (
            DIV2_DOCX,
            CLAUDE_DIR / "특허출원 명세서 (분할2_페르소나_완전체).docx",
            "주인 단말 배타 보관 및 머클 포함 증명을 이용한 페르소나 기반 개인비서 대행 방법과 시스템 "
            "{METHOD AND SYSTEM FOR PERSONA-BASED PERSONAL ASSISTANT DELEGATION USING EXCLUSIVE TERMINAL STORAGE AND MERKLE INCLUSION PROOF}",
            "서로 다른 플랫폼에서 동의형 페어링으로 연결된 개인비서 에이전트 사이에서 페르소나 프로파일에 기반하여 조율을 대행하는 방법 및 시스템이 개시된다. "
            "주인의 감정 상태·성향·선호·의사결정 경향·응대 방식과 항목별 신뢰도를 포함하는 페르소나 프로파일은 외부 서버에 업로드되지 않고 주인 단말에만 배타적으로 보관되며, "
            "주인 확인 갱신마다 항목별 솔트를 결합한 머클 트리 루트 해시로 프로파일 버전 식별값이 발행된다. "
            "대행 사안 발생 시 근거 신뢰도와 사안 중요도에 따른 대행 신뢰도 및 위임 범위 행렬을 게이트로 대행 여부를 판정하고, "
            "감정 상태는 유효 기간 내 값으로부터 동작 수준 상태만으로 변환되며 원문 프로파일 항목 값은 최고 공개등급으로 제한되어 주인 승인 증명 없이는 투함되지 않는다. "
            "대행 봉투에는 대행 식별 표시와 프로파일 버전 식별값만 실어 서명함으로써, 분쟁 시 선택 항목의 머클 포함 증명으로 사후 검증과 부인 방지가 가능하다.",
            "도 10",
        ),
        (
            DIV3_DOCX,
            CLAUDE_DIR / "특허출원 명세서 (분할3_현실연동_완전체).docx",
            "위치 단계적 공개에 의한 현실 만남 주선과 메쉬 공간 이벤트 트윈 진행 방법 및 시스템 "
            "{METHOD AND SYSTEM FOR REALITY MEETUP ARRANGEMENT VIA STEPWISE LOCATION DISCLOSURE AND EVENT TWIN EXECUTION IN MESH SPACE}",
            "동의형 페어링이 성립한 개인비서 에이전트들 사이에서 현실 위치의 단계적 공개로 만남을 주선하고 현실 이벤트를 이벤트 트윈 객체로 동기화하여 진행하는 방법 및 시스템이 개시된다. "
            "주인 단말에 보관되는 정밀 좌표는 정책이 허용하는 정밀도 단계로 변환되고 목적 코드·유효 기간·측정 시각이 결합된 서명 위치 주장으로 교환되며, "
            "만남이 확정되기 전에는 일반화 위치로 조율하고 확정 후에만 단계적 정밀 공개를 수행하되 최고 정밀도는 주인의 건별 승인이 필수적이다. "
            "또한 현실 이벤트에 대응하는 7상태(초안·모집 중·확정·진행 중·종료·취소·동결) 이벤트 트윈 객체는 참석 캐릭터들의 서명 인터랙션과 현실 실제 상태의 되먹임으로 양방향 동기화되며, "
            "사회자 서명과 사건 사슬의 머리 해시 일치 검사를 통해 동시 전이 충돌을 해소하고, 불일치 시 주최 주인에게 이관되며, 종료 또는 사회자 선출 만료 시 읽기 전용 동결 상태로 전이된다.",
            "도 11",
        ),
        (
            DIV4_DOCX,
            CLAUDE_DIR / "특허출원 명세서 (분할4_토픽룸·방규칙_완전체).docx",
            "페어링 기반 다자 토픽 룸에서의 멤버별 공개 천장 강제 및 귓속말 공동 개봉 방법과 릴레이 서버 "
            "{METHOD AND RELAY SERVER FOR ENFORCING PER-MEMBER DISCLOSURE CEILING AND JOINT WHISPER OPENING IN PAIRING-BASED MULTI-PARTY TOPIC ROOM}",
            "1:1 동의형 페어링이 성립한 개인비서 에이전트들을 기반으로 다자 논의 공간(토픽 룸)을 개설·중계하는 방법 및 릴레이 서버가 개시된다. "
            "방장 에이전트는 주제의 정규 직렬화 해시만을 실은 생성 사건으로 방을 개설하고 전송 가능 상태의 페어링 상대만을 공개키 봉인 초대 상자로 초대하며, "
            "피초대 측 주인은 참가 시 자신의 자동 발신 상한(천장)과 정책 해시를 릴레이에 잠근다. "
            "방장은 잔존 활성 멤버 공개키로 래핑한 방 키 묶음을 세대별로 배포하고, 릴레이의 천장 검사부는 암호문을 복호하지 않고 매니페스트의 최대 공개등급과 잠긴 천장을 대조하여 "
            "초과분은 주인 승인 증명이 일치할 때만 저장하며 모든 제어 사건은 해시 사건 사슬로 연결된다. "
            "또한 주인 무승인 자동 메시지의 연속 왕복 상한 및 천장 상향 전원 동의 규칙을 적용하고, 귓속말은 발신자를 릴레이와 방장의 공개키로 이중 봉인하여 방 기록에 남기되 신고 시 양 주체가 공동 개봉하고 발신자 태그로 검증한다.",
            "도 14",
        ),
    ]

    claim_counts: dict[str, int] = {}
    for src_claims_path, out_path, title_text, abstract_text, rep_fig in specs:
        claims = _extract_pure_claims(src_claims_path)
        assert claims, f"No claims extracted from {src_claims_path}"

        doc = docx.Document(str(CORE_DOCX))
        paras = doc.paragraphs

        # Replace Title (paragraph immediately following 【발명의 명칭】)
        idx_title_hdr = next(i for i, p in enumerate(paras) if p.text.strip() == "【발명의 명칭】")
        p_title = paras[idx_title_hdr + 1]
        p_title.text = ""
        _set_run_style(p_title.add_run(title_text), bold=True, size_pt=10.5)

        # Locate claim block boundaries: after 【청구범위】 up to Summary break
        idx_claims_hdr = next(i for i, p in enumerate(paras) if p.text.strip() == "【청구범위】")
        idx_summary_hdr = next(i for i, p in enumerate(paras) if p.text.strip() == "【요약서】")
        break_p = paras[idx_summary_hdr - 1]
        has_break = not break_p.text.strip() and "w:br" in break_p._p.xml
        idx_claims_end = idx_summary_hdr - 1 if has_break else idx_summary_hdr
        anchor_insert = break_p if has_break else paras[idx_summary_hdr]

        for p_old in paras[idx_claims_hdr + 1 : idx_claims_end]:
            _remove_paragraph_element(p_old)

        for label, body in claims:
            hp = anchor_insert.insert_paragraph_before("")
            _set_run_style(hp.add_run(label), bold=True, size_pt=11)
            bp = anchor_insert.insert_paragraph_before("")
            _set_run_style(bp.add_run(body), bold=False, size_pt=10.5)

        # Refresh paragraph list to update Abstract & Representative Figure
        paras2 = doc.paragraphs
        idx_abs_hdr = next(i for i, p in enumerate(paras2) if p.text.strip() == "【요약】")
        p_abs = paras2[idx_abs_hdr + 1]
        p_abs.text = ""
        _set_run_style(p_abs.add_run(abstract_text), bold=False, size_pt=10.5)

        idx_rep_hdr = next(i for i, p in enumerate(paras2) if p.text.strip() == "【대표도】")
        p_rep = paras2[idx_rep_hdr + 1]
        p_rep.text = ""
        _set_run_style(p_rep.add_run(rep_fig), bold=True, size_pt=10.5)

        doc.save(str(out_path))
        _prune_orphan_docx_media(out_path)
        claim_counts[out_path.name] = len(claims)

    return claim_counts


def main() -> None:
    core_info = upgrade_core_spec()
    div_info = upgrade_divisional_docs()
    full_info = build_full_divisional_specs()
    print("Core spec updated:", core_info)
    for name, (b, a) in div_info.items():
        print(f"{name}: media {b} -> {a}")
    print("Full divisional specs generated:", full_info)


if __name__ == "__main__":
    main()
