"""Verification tests asserting structural integrity and zero regressions in the generated .docx files."""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

import docx

from tol_core.crypto import verify_bytes

ROOT = Path(__file__).resolve().parent.parent
PATENT_OUT = ROOT / "특허 명세서_출원제출용_최종본.docx"
COMPANION_OUT = ROOT / "특허 출원 참고자료 및 선행기술 대비표.docx"
DESIGN_OUT = ROOT / "설계서 v1.0 최종본.docx"
DEPLOY_GUIDE_MD = ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md"
DEPLOY_GUIDE_DOCX = ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx"


def _doc_text(doc: docx.Document) -> str:
    return "\n".join([p.text for p in doc.paragraphs] + [c.text for t in doc.tables for r in t.rows for c in r.cells])


def _count_images(docx_path: Path) -> int:
    with zipfile.ZipFile(docx_path) as z:
        return sum(1 for n in z.namelist() if n.startswith("word/media/"))


def test_formal_patent_spec_structure_and_fixes():
    assert PATENT_OUT.exists()
    assert _count_images(PATENT_OUT) == 13

    doc = docx.Document(str(PATENT_OUT))
    full_txt = _doc_text(doc)

    # Required KIPO formal bracket headings
    for tag in [
        "【명세서】",
        "【발명의 명칭】",
        "【기술분야】",
        "【배경기술】",
        "【선행기술문헌】",
        "【발명의 내용】",
        "【해결하려는 과제】",
        "【과제의 해결 수단】",
        "【발명의 효과】",
        "【도면의 간단한 설명】",
        "【발명을 실시하기 위한 구체적인 내용】",
        "【부호의 설명】",
        "【특허청구범위】",
        "【요약서】",
        "【도면】",
    ]:
        assert tag in full_txt, f"Missing KIPO section {tag}"

    # All 54 claims present
    for n in range(1, 55):
        assert f"【청구항 {n}】" in full_txt, f"Missing Claim {n}"

    # Extract each claim text carefully
    claims: dict[int, str] = {}
    cur_c: int | None = None
    for p in doc.paragraphs:
        m = re.match(r"^【청구항 (\d+)】$", p.text.strip())
        if m:
            cur_c = int(m.group(1))
            continue
        if p.text.strip().startswith("【요약서】"):
            cur_c = None
        elif cur_c is not None and p.text.strip():
            claims[cur_c] = p.text.strip()

    assert len(claims) == 54
    assert "실시예 15" in full_txt and "기업 서비스 주체" in claims[53] and "기업 간 연방 게이트웨이" in claims[54]
    # Fixed dependencies (Claims 43, 46, 47, 48 -> 제1항에 있어서)
    for c_idx in (43, 46, 47, 48):
        assert claims[c_idx].startswith("제1항에 있어서,"), f"Claim {c_idx} dependency not fixed: {claims[c_idx][:40]}"
    # Fixed subject in Claim 44 & §18.2
    assert "에이전트의 등록된 서명 키가 분실 또는 파괴되어" in claims[44]
    assert "릴레이의 서명 키" not in full_txt and "릴레이 서명 키" not in full_txt
    # Claim 26 exclusive local storage
    assert "배타적으로 보관" in claims[26]
    # §14.3 7-state frozen support
    assert "frozen(동결)" in full_txt

    # Zero internal meeting tags or wrong spelling
    for forbidden in ["매쉬", "N-P1", "P-NEW", "ET-387", "ET-321", "AS-Q14", "동동", "미확정 부록", "청구항 신설 후보", "— 청구범위 끝 —"]:
        assert forbidden not in full_txt, f"Forbidden working draft leak found: {forbidden}"

    # Blank applicant/inventor fields preserved in cover table
    t0 = doc.tables[0]
    row_map = {r.cells[0].text.strip(): r.cells[1].text.strip() for r in t0.rows}
    assert "기재 필요" in row_map.get("출원인", "")


def test_patent_companion_doc():
    assert COMPANION_OUT.exists()
    doc = docx.Document(str(COMPANION_OUT))
    txt = _doc_text(doc)
    assert "1020260076355" in txt
    assert "청구항 49~54" in txt
    assert "부록 A" in txt and "부록 D" in txt


def test_design_final_doc_structure_and_vectors():
    assert DESIGN_OUT.exists()
    assert _count_images(DESIGN_OUT) == 5

    doc = docx.Document(str(DESIGN_OUT))
    full_txt = _doc_text(doc)

    # Check proper logical ordering using actual Heading paragraphs (excluding TOC):
    # §16, §17, §18 MUST come BEFORE 부록 A, 부록 B, 부록 C, 부록 D!
    heading_positions = {p.text.strip(): idx for idx, p in enumerate(doc.paragraphs) if p.style.name in ("Heading 1", "Heading 2")}
    idx_16 = next(i for txt, i in heading_positions.items() if txt.startswith("16. 토픽 룸"))
    idx_18_12 = next(i for txt, i in heading_positions.items() if txt.startswith("18.12 복원·아카이브"))
    idx_app_a = next(i for txt, i in heading_positions.items() if txt.startswith("부록 A."))
    idx_app_b = next(i for txt, i in heading_positions.items() if txt.startswith("부록 B."))
    idx_app_c = next(i for txt, i in heading_positions.items() if txt.startswith("부록 C."))
    idx_app_d = next(i for txt, i in heading_positions.items() if txt.startswith("부록 D."))
    assert 0 < idx_16 < idx_18_12 < idx_app_a < idx_app_b < idx_app_c < idx_app_d
    assert all("— 문서 끝 —" != p.text.strip() for p in doc.paragraphs[:idx_app_d])

    # Contradiction fixes & API additions
    assert "POST /v1/pairings/{id}/confirm" in full_txt
    assert "WS /v1/stream" in full_txt
    assert "OD-T1" in full_txt and "AS-Q14" in full_txt

    # Verify A.8 cryptographic test vectors embedded in docx actually verify!
    for p in doc.paragraphs:
        if '"signing_preimage"' in p.text and '"ed25519_signature_b64"' in p.text:
            vec = json.loads(p.text)
            pre = vec["signing_preimage"].replace("\\n", "\n").encode("utf-8")
            assert verify_bytes(vec["pub_a_b64"], pre, vec["ed25519_signature_b64"])
            break
    else:
        assert False, "Appendix A.8 test vector block not found"


def test_deployment_guide_md_and_docx():
    assert DEPLOY_GUIDE_MD.exists()
    assert DEPLOY_GUIDE_DOCX.exists()
    assert _count_images(DEPLOY_GUIDE_DOCX) == 2

    md_txt = DEPLOY_GUIDE_MD.read_text(encoding="utf-8")
    doc_txt = _doc_text(docx.Document(str(DEPLOY_GUIDE_DOCX)))
    for marker in (
        "1장.",
        "2장.",
        "3장.",
        "4장.",
        "5장.",
        "AssistantMeshSDK",
        "HttpRelayTransport",
        "POST /v1/pairings/{id}/confirm",
        "AS-Q14",
    ):
        assert marker in md_txt, f"Missing {marker} in deployment guide Markdown"
        assert marker in doc_txt, f"Missing {marker} in deployment guide docx"


def test_claude_filing_package_upgraded():
    claude_dir = ROOT / "claude"
    core_path = claude_dir / "특허출원 명세서 (코어 본출원).docx"
    div1_path = claude_dir / "분할1_업무·하이브리드_청구범위.docx"
    div2_path = claude_dir / "분할2_페르소나_청구범위.docx"
    div3_path = claude_dir / "분할3_현실연동_청구범위.docx"
    div4_path = claude_dir / "분할4_토픽룸·방규칙_청구범위.docx"
    guide_md = claude_dir / "출원_패키지_가이드_및_청구항_대응표.md"

    for p in (core_path, div1_path, div2_path, div3_path, div4_path, guide_md):
        assert p.exists(), f"Missing {p}"

    # 1. Core parent spec: Claims 1..37, sequential 【0001】..【0267】, numerals 1000..1070, Ex 13..14, 15 imgs, no leaks
    assert _count_images(core_path) == 15
    core_doc = docx.Document(str(core_path))
    core_txt = _doc_text(core_doc)
    for forbidden in ("ET-387", "매쉬"):
        assert forbidden not in core_txt, f"Forbidden leak in Claude core spec: {forbidden}"

    nums = [
        int(m.group(1))
        for p in core_doc.paragraphs
        for m in [re.match(r"^【(\d{4})】", p.text.strip())]
        if m is not None
    ]
    assert nums == list(range(1, 270))

    core_claims = [
        int(m.group(1))
        for p in core_doc.paragraphs
        for m in [re.match(r"^【청구항 (\d+)】$", p.text.strip())]
        if m is not None
    ]
    assert core_claims == list(range(1, 39))
    assert "롤링(rolling) 시간당 제1 상한" in core_txt
    assert "전이 마커를 선기록하여" in core_txt
    assert "주인 지시가 입력되면" in core_txt
    assert "실시예 13 — 토픽 룸" in core_txt
    assert "실시예 14 — 롤링 24시간 속도 제한" in core_txt
    assert "실시예 15 — 다중 주체" in core_txt

    ref_nums = {r.cells[0].text.strip(): r.cells[1].text.strip() for r in core_doc.tables[1].rows}
    for code in ("1000", "1010", "1020", "1030", "1040", "1050", "1060", "1070"):
        assert code in ref_nums

    # 2. Divisional 1..4: exact claim counts and 0 orphan images
    for div_path, expected_count in ((div1_path, 10), (div2_path, 10), (div3_path, 9), (div4_path, 14)):
        assert _count_images(div_path) == 0, f"Orphan images remain in {div_path.name}"
        dd = docx.Document(str(div_path))
        c_list = [
            int(m.group(1))
            for p in dd.paragraphs
            for m in [re.match(r"^【청구항 (\d+)】$", p.text.strip())]
            if m is not None
        ]
        assert c_list == list(range(1, expected_count + 1)), f"Unexpected claims in {div_path.name}: {c_list}"

    div3_txt = _doc_text(docx.Document(str(div3_path)))
    assert "사건 사슬의 머리 해시" in div3_txt
    assert "이중으로 봉인된 발신자" in div3_txt

    div4_txt = _doc_text(docx.Document(str(div4_path)))
    assert "토픽 룸 중계 방법" in div4_txt
    assert "천장을 넘거나" in div4_txt

    # 3. Complete standalone Divisional Specs 1..4 (Full Detailed Description + Specific Claims + Abstract + 15 Figures)
    full_divs = [
        (claude_dir / "특허출원 명세서 (분할1_업무·하이브리드_완전체).docx", 10, "도 7", "하이브리드 게이트웨이"),
        (claude_dir / "특허출원 명세서 (분할2_페르소나_완전체).docx", 10, "도 10", "머클 트리 루트 해시"),
        (claude_dir / "특허출원 명세서 (분할3_현실연동_완전체).docx", 9, "도 11", "이벤트 트윈 객체"),
        (claude_dir / "특허출원 명세서 (분할4_토픽룸·방규칙_완전체).docx", 14, "도 14", "토픽 룸"),
    ]
    for fpath, expected_claims, expected_rep_fig, expected_kw in full_divs:
        assert fpath.exists(), f"Missing complete divisional spec: {fpath}"
        assert _count_images(fpath) == 15
        fdoc = docx.Document(str(fpath))
        ftxt = _doc_text(fdoc)
        assert "【발명의 설명】" in ftxt and "【요약서】" in ftxt and "【도면】" in ftxt
        assert "이 문서는 법률 의견이 아니다" not in ftxt
        assert "원출원(코어 본출원) 명세서의" not in ftxt
        assert "아래 청구항은 인용문헌의 청구 구성에 없는" not in ftxt
        assert expected_kw in ftxt
        fnums = [
            int(m.group(1))
            for p in fdoc.paragraphs
            for m in [re.match(r"^【(\d{4})】", p.text.strip())]
            if m is not None
        ]
        assert fnums == list(range(1, 270))
        fc_list = [
            int(m.group(1))
            for p in fdoc.paragraphs
            for m in [re.match(r"^【청구항 (\d+)】$", p.text.strip())]
            if m is not None
        ]
        assert fc_list == list(range(1, expected_claims + 1))
        idx_rep = next(i for i, p in enumerate(fdoc.paragraphs) if p.text.strip() == "【대표도】")
        assert fdoc.paragraphs[idx_rep + 1].text.strip() == expected_rep_fig
