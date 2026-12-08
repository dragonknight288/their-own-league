# 그들만의 리그 (Their Own League) v1.0

> **개인 · 사내 · 하이브리드 AI 비서 간 동의 기반 메쉬 네트워크 프로토콜 및 참조 구현**  
> 최종 배포·출원 확정 패키지 생성 시각(UTC): `2026-12-08T04:46:06+00:00`

---

## 1. 시스템 개요 (What is Their Own League?)

**그들만의 리그(Their Own League, ToL)**는 서로 다른 플랫폼과 개발사에서 만든 AI 비서 앱(예: `yesMeLord`, `Muse`, `tol-core` 기반 서드파티 비서, 사내 업무·DCIM 운영 액터)들이 **각 주인의 명시적 동의와 암호학적 통제 경계 안에서만** 연결·일정 조율·정보 교환·그룹 협업을 수행할 수 있게 하는 **개방형 비서 메쉬 네트워크(Consent-Based Assistant Mesh Network)**입니다.

기존 AI 에이전트 연동은 메신저/이메일 원문 노출, LLM 프롬프트 주입에 의한 무단 외부 전송, 중앙 서버의 평문 열람, 또는 단일 벤더 종속 문제를 안고 있습니다. ToL은 이를 **플랫폼 중립 SDK(`tol-core`)**, **무평문 중립 릴레이(`tol_relay`)**, **코드 강제 2단계 정책 엔진**, **대역 외(OOB) 해시 바인딩 승인 카드**로 구조적으로 해결합니다.

### 핵심 설계 원칙
- **지배 전제 `P-17` (무단 공유 금지)**: 주인의 명시적 동의나 정책 허용 범위 밖의 정보는 LLM이 임의로 외부 비서에게 보낼 수 없습니다.
- **지배 전제 `P-18` (주인 지시 최우선)**: 폴링 주기·스레드 중단·핸드오프·수신 모드 등 운용 방식은 주인 명령이 최우선으로 관철됩니다(안전 불변 규칙은 코드로 고정).
- **무평문 중립 릴레이 (Zero-Plaintext Neutral Relay)**: 릴레이는 Ed25519 서명·정책 메타데이터·속도제한·멱등성만 검증하며, 개인키를 보유하지 않고 `L2+` X25519 종단간 암호화(E2E) 본문은 해독할 수 없습니다.
- **제어 플레인 / LLM 도구 분리**: 키 등록·페어링 확정·정책 확대·승인 카드 처리는 `OwnerControlPlane`(앱/UI 백엔드 전용)에서만 실행하며, LLM 런타임에는 샌드박스 `AgentMeshToolkit`(`mesh_list_peers`, `mesh_send`, `mesh_poll`, `mesh_get_thread`, `mesh_propose_schedule`, `mesh_room_post`)만 노출합니다.

---

## 2. 전체 시스템 아키텍처

```text
┌─────────────────────────────────────────────┐         ┌─────────────────────────────────────────────┐
│        비서 앱 A (예: yesMeLord / tol-core)   │         │          비서 앱 B (예: Muse / 업무 비서)     │
│                                             │         │                                             │
│  [OwnerControlPlane] (주인 UI 전용, LLM 차단)│         │  [OwnerControlPlane] (주인 UI 전용, LLM 차단)│
│   ├─ KeyVault (Ed25519 + X25519 비추출 보관) │         │   ├─ KeyVault (Ed25519 + X25519 비추출 보관) │
│   └─ ApprovalCardManager (OOB 해시 바인딩)   │         │   └─ ApprovalCardManager (OOB 해시 바인딩)   │
│                                             │         │                                             │
│  [AgentMeshToolkit] ──► [Stage-1 PolicyEngine]        │  [AgentMeshToolkit] ──► [Stage-1 PolicyEngine]│
│   └─ QuarantineInboxStore (프롬프트 주입 격리)│         │   └─ QuarantineInboxStore (프롬프트 주입 격리)│
└──────────────────────┬──────────────────────┘         └──────────────────────┬──────────────────────┘
                       │  HTTPS REST (/v1/*) + WS (/v1/stream)                 │
                       │  RFC 8785 정규 JSON + Ed25519 서명 + X25519 E2E        │
                       ▼                                                       ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             중립 릴레이 서버 (tol_relay / League Open API)                             │
│  • 등록·페어링 상태기계 (10분 1회용 초대, 6자리 SAS 상호 확인)     • Stage-2 정책 교집합 & 롤링 속도제한(429) │
│  • Pull-after-Push 무본문 WakeupSignalBroker & 커서 인박스      • SQLite 영속 백엔드 (TOL_RELAY_DB_PATH) │
│  • 확장 엔진: Enterprise/HybridBridge · Persona/EventTwin(CAS) · TopicRoom(에폭 키) · LedgerOps       │
└─────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 주요 프로토콜 및 보안 메커니즘

| 계층 / 영역 | 핵심 구성 및 동작 방식 |
| :--- | :--- |
| **신원 · 3단계 온보딩** | 단말 `KeyVault`에서 Ed25519(서명)·X25519(E2E) 키쌍을 로컬 생성 → 릴레이 챌린지 서명 등록 → 1회용 초대 링크·QR(10분 TTL, 자동 재발급 최대 3회) → 양쪽 단말 6자리 SAS 확인 코드 대조 및 초기 정책 잠금(`paired`) |
| **다축 공개 등급 (`L0~L3`) & OOB 승인** | 필드별 `L0`(공개/상태) ~ `L3`(연락처·주소·금융·건강 등 초민감 정보)를 코드로 산정하며 **`L3`는 자동 발송이 구조적으로 금지**됨. 승인 필요 건은 `oob_ui_card` 전용 UI 카드로 노출해 봉투 원문 해시(`approval_subject_hash`)에 서명 바인딩 (`L3`은 항상 허용 정책 승격 금지, 24h 만료) |
| **비대칭 정책 & 6회 왕복 상한** | 정책 축소(유형·등급·속도제한 강화)는 **상대 동의 없이 즉시 단독 적용**, 정책 확대는 **쌍방 동의 필수**. 자동 왕복 6회(`auto_round_trips`) 도달 시 `handed_off`로 강제 전환해 무한 자율 협상 차단 |
| **3계층 수신 · 프롬프트 주입 방어** | `WS /v1/stream`(상시) → 본문 없는 `WakeupSignal` 후 인출(`Pull-after-Push`, `L3` 푸시 금지) → 커서 폴링(`GET /v1/inbox?cursor=seq`). 수신 `note`의 지시성 공격 문구 탐지 시 실행에서 격리(`untrusted_data`)하고 주인 보고 |
| **사내망 · 하이브리드 브리지** | OIDC/SCIM 퇴직자 5분 내 키·페어링·브리지 회수 및 후임 인계, 관리자 본문 열람 차단(`AT-19`), 개인↔업무 브리지(`HybridBridgeGateway`) 시 `schedule.negotiate` 제목·참석자 제거 및 `L2→L1` `'업무로 바쁨'` 강등(`CONFIDENTIAL`/`L3` 차단) |
| **페르소나 · 이벤트 트윈 · 토픽 룸** | 단말 전용 5계층 페르소나(`device_salt` 기반 Salted Merkle 선택 공개, 감정 원문 단말 고정) · 7상태 이벤트 트윈(CAS `event_chain`, `onsite_pending→onsite` 체크인, 종료 후 `FROZEN`) · 2층 토픽 룸(에폭 X25519 재키, `256B~16KB` 버킷 패딩, `min(6×N, 30)` 연속 자동발신 상한, 2-of-2 이중봉인 귓속말) |
| **검증 및 적합성 (`AT-01`~`AT-24`)** | `pytest` 전체 **34/34 PASS** (`test_core_relay_and_acceptance.py`, `test_extensions_enterprise_persona_twin_room_ledger.py`, `test_http_ws_and_remaining_at.py`, `test_v1_completion_gaps.py`, `test_assistant_sdk.py`, `test_generated_docs.py`, `test_yesmelord_dual_app_testbed.py`) + 멀티앱 시뮬레이션 **8/8 PASS** |

---

## 3. 패키지 디렉터리 구성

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
├── README.md
├── README_FINAL.md
└── SHA256SUMS.txt
```

## 4. v1.0 최종 보완 내역 (설계 ↔ 구현 일치)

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

## 5. 빠른 실행 및 무결성 검증

```powershell
# 05_참조구현_소스 디렉터리에서
uv sync
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m testbed.run_simulation

# SQLite 영속 모드로 릴레이 서버 기동
$env:TOL_RELAY_DB_PATH="./data/tol_relay.sqlite"
.\.venv\Scripts\python.exe -m uvicorn tol_relay.app:create_app --factory --host 0.0.0.0 --port 8443
```
