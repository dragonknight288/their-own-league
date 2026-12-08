"""Assemble and verify the finalized v1.0 release bundle in `c:\\Data\\their-own-league_final`."""

from __future__ import annotations

import hashlib
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get("TOL_FINAL_EXPORT_DIR", r"c:\Data\their-own-league_final"))
PYTEST_LOG = Path(os.environ.get("TOL_PYTEST_LOG", ROOT / "testbed" / "PYTEST_VERIFICATION.txt"))

EXCLUDE_NAMES = {".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_file(src: Path, dst: Path) -> None:
    if not src.exists():
        raise FileNotFoundError(f"Missing deliverable source file: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def _ignore_junk(_dir: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        if name in EXCLUDE_NAMES or any(name.endswith(s) for s in EXCLUDE_SUFFIXES):
            ignored.add(name)
    return ignored


def _copy_tree(src: Path, dst: Path) -> None:
    if not src.exists():
        raise FileNotFoundError(f"Missing source directory: {src}")
    shutil.copytree(src, dst, dirs_exist_ok=True, ignore=_ignore_junk)


def main() -> None:
    if TARGET.exists():
        shutil.rmtree(TARGET)
    TARGET.mkdir(parents=True, exist_ok=True)

    # 1. Design deliverables
    _copy_file(ROOT / "설계서 v1.0 최종본.docx", TARGET / "01_설계서" / "설계서 v1.0 최종본.docx")
    _copy_tree(ROOT / "assets" / "design_figs", TARGET / "01_설계서" / "figures")

    # 2. Deployment & integration guide
    _copy_file(
        ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx",
        TARGET / "02_배포_연동가이드" / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx",
    )
    _copy_file(
        ROOT / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md",
        TARGET / "02_배포_연동가이드" / "비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md",
    )

    # 3. Patent filing package
    patent_root = TARGET / "03_특허_출원용_최종본"
    _copy_file(
        ROOT / "특허 명세서_출원제출용_최종본.docx",
        patent_root / "통합본" / "특허 명세서_출원제출용_최종본.docx",
    )
    _copy_file(
        ROOT / "특허 출원 참고자료 및 선행기술 대비표.docx",
        patent_root / "통합본" / "특허 출원 참고자료 및 선행기술 대비표.docx",
    )

    div_dir = patent_root / "분할출원_패키지"
    _copy_file(ROOT / "claude" / "출원_패키지_가이드_및_청구항_대응표.md", div_dir / "출원_패키지_가이드_및_청구항_대응표.md")
    for fname in (
        "특허출원 명세서 (코어 본출원).docx",
        "특허출원 명세서 (분할1_업무·하이브리드_완전체).docx",
        "특허출원 명세서 (분할2_페르소나_완전체).docx",
        "특허출원 명세서 (분할3_현실연동_완전체).docx",
        "특허출원 명세서 (분할4_토픽룸·방규칙_완전체).docx",
    ):
        _copy_file(ROOT / "claude" / fname, div_dir / fname)

    for fname in (
        "분할1_업무·하이브리드_청구범위.docx",
        "분할2_페르소나_청구범위.docx",
        "분할3_현실연동_청구범위.docx",
        "분할4_토픽룸·방규칙_청구범위.docx",
    ):
        _copy_file(ROOT / "claude" / fname, div_dir / "청구범위_단독본" / fname)

    _copy_tree(ROOT / "assets" / "patent_figs", patent_root / "도면_원본")

    # 4. Verification & simulation reports
    rep_dir = TARGET / "04_검증_시뮬레이션_리포트"
    _copy_file(ROOT / "testbed" / "SIMULATION_REPORT.md", rep_dir / "SIMULATION_REPORT.md")
    if PYTEST_LOG.exists():
        _copy_file(PYTEST_LOG, rep_dir / "PYTEST_VERIFICATION.txt")

    # 5. Clean reference implementation source
    src_dir = TARGET / "05_참조구현_소스"
    for fname in ("pyproject.toml", "README.md", "uv.lock"):
        _copy_file(ROOT / fname, src_dir / fname)
    for sub in ("tol_core", "tol_relay", "testbed", "tests", "scripts"):
        _copy_tree(ROOT / sub, src_dir / sub)

    # 6. Top-level release manifest
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    readme_text = f"""# 그들만의 리그 (Their Own League) v1.0 최종 배포·출원 확정 패키지

생성 시각(UTC): `{generated_at}`

## 1. 패키지 디렉터리 구성

```text
their-own-league_final/
├── 01_설계서/
│   ├── 설계서 v1.0 최종본.docx
│   └── figures/                     (설계 도면 PNG 5종)
├── 02_배포_연동가이드/
│   ├── 비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx
│   └── 비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md
├── 03_특허_출원용_최종본/
│   ├── 통합본/
│   │   ├── 특허 명세서_출원제출용_최종본.docx
│   │   └── 특허 출원 참고자료 및 선행기술 대비표.docx
│   ├── 분할출원_패키지/
│   │   ├── 출원_패키지_가이드_및_청구항_대응표.md
│   │   ├── 특허출원 명세서 (코어 본출원).docx
│   │   ├── 특허출원 명세서 (분할1_업무·하이브리드_완전체).docx
│   │   ├── 특허출원 명세서 (분할2_페르소나_완전체).docx
│   │   ├── 특허출원 명세서 (분할3_현실연동_완전체).docx
│   │   ├── 특허출원 명세서 (분할4_토픽룸·방규칙_완전체).docx
│   │   └── 청구범위_단독본/
│   └── 도면_원본/                   (특허 도면 15종)
├── 04_검증_시뮬레이션_리포트/
│   ├── SIMULATION_REPORT.md
│   └── PYTEST_VERIFICATION.txt
├── 05_참조구현_소스/
│   ├── tol_core/
│   ├── tol_relay/
│   ├── testbed/
│   ├── tests/
│   └── scripts/
├── README_FINAL.md
└── SHA256SUMS.txt
```

## 2. v1.0 최종 보완 내역 (설계 ↔ 구현 일치)

1. **암호·프라이버시 프리미티브 (`tol_core/crypto.py`, `tol_relay/persona_reality.py`)**
   - `device_salt` 기반 **Salted Merkle Tree** (`build_salted_merkle_tree`, `merkle_leaf_hash`, `verify_merkle_proof`) 및 `PersonaEngine` 대행 메타데이터 `profile_merkle_root` 연동(`raw emotion` 원문 차단 유지).
   - **2-of-2 이중봉인 귓속말 (`seal_dual_whisper_sender`, `open_dual_whisper_joint`)**: 소유자/방장 및 릴레이 공동 승인·복호 시에만 발신자 식별자 복원.
   - `key_rotation_signing_bytes`: 구키+신키 이중 서명 24시간 중첩 회전 검증 페이로드.
2. **7상태 이벤트 트윈 및 토픽 룸 무결성 (`tol_relay/persona_reality.py`, `tol_relay/topic_room.py`)**
   - `EventTwinEngine` · `TopicRoomManager` 공용 암호화 해시체인 `event_chain` 및 `CAS(expected_prev_head)` 충돌 방지(`409`).
   - 이벤트 트윈 현장 체크인 2단계(`onsite_pending -> onsite`) 및 플로어 중계(승인 필수, `L3` 차단).
   - 토픽 룸 연속 무승인 자동발신 상한 `min(6×N, 30)`(주인 발신 시 초기화), 멤버별 동적 예산 `max(20, ceil(100/N))`, 사회자 지명·24h 수락, 고정 메시지 최대 3건, 발언 순서 관리.
3. **릴레이 영속화 · Open API 확장 · SDK 바인딩 (`tol_relay/persistence.py`, `service.py`, `app.py`, `tol_core/`)**
   - `SQLiteRelayStore` (`TOL_RELAY_DB_PATH`) 내장 및 재기동 상태 복원(암호문·블라인딩 메타데이터 전용).
   - `/healthz`, `/v1/assistants/rotate`, `/v1/rooms/*`, `/v1/twins/*` REST 엔드포인트 완비.
   - `HttpRelayTransport` · `InProcessRelayTransport` · `TolAdapterClient.mesh_rotate_keys` · `AgentMeshToolkit` (`mesh_room_post` 포함) 연동.

## 3. 빠른 실행 및 무결성 검증

```powershell
# 05_참조구현_소스 디렉터리에서
uv sync
.\\.venv\\Scripts\\python.exe -m pytest -v
.\\.venv\\Scripts\\python.exe -m testbed.run_simulation

# SQLite 영속 모드로 릴레이 서버 기동
$env:TOL_RELAY_DB_PATH="./data/tol_relay.sqlite"
.\\.venv\\Scripts\\python.exe -m uvicorn tol_relay.app:create_app --factory --host 0.0.0.0 --port 8443
```
"""
    (TARGET / "README_FINAL.md").write_text(readme_text, encoding="utf-8")

    # 7. SHA-256 manifest of all exported files
    all_files = sorted(
        (p for p in TARGET.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt"),
        key=lambda p: p.relative_to(TARGET).as_posix(),
    )
    lines = [f"{_sha256_file(p)}  {p.relative_to(TARGET).as_posix()}" for p in all_files]
    (TARGET / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Exported {len(all_files)} files cleanly to {TARGET}")


if __name__ == "__main__":
    main()
