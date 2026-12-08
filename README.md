# 그들만의 리그 (Their Own League) v1.0

> **개인 · 사내 · 기업 서비스 · AI 인턴 간 동의 기반 메쉬 네트워크 프로토콜 및 참조 구현 (P2P · B2C · B2B)**  
> 최종 배포·출원 확정 패키지 생성 시각(UTC): `2026-12-08T06:15:06+00:00`

---

## 1. 시스템 개요 (What is Their Own League?)

**그들만의 리그(Their Own League, ToL)**는 개인 비서(`yesMeLord`, `Muse` 등)뿐만 아니라 **기업의 업무종사자 비서(`employee`)**, **회사 서비스 담당 비서(`company_service`: CS·예약·물류 등)**, 그리고 감독자 아래 직무·성향별로 개별화된 **AI 에이전트 인스턴스(`ai_agent_intern`: 인턴 1, 인턴 2 등)**가 **명시적 동의와 암호학적 통제 경계 안에서** 안전하게 연결·협업하는 **개방형 비서 메쉬 네트워크**입니다.

이를 통해 단일 프로토콜 위에서 다음 세 가지 메쉬 토폴로지를 모두 완성합니다.
- **P2P 메쉬 (개인 ↔ 개인)**: 일정 조율, 프라이버시 보존 만남 세션, 토픽 룸
- **B2C 메쉬 (개인 ↔ 회사 서비스 · 담당자 · AI 인턴)**: 고객 개인 비서와 기업 서비스/인턴 비서 간 동의 기반 예약·상담·A/S 조율
- **B2B 메쉬 (기업 A ↔ 기업 B)**: 양측 조직 상한 교집합(`OrgA ∩ OrgB`)과 이중 승인 게이트웨이(`B2BFederationPair`) 아래 기업간 업무·물류·조달 협업

### 핵심 설계 원칙
- **지배 전제 `P-17` (무단 공유 금지)**: 주인(또는 조직/감독자)의 명시적 동의와 정책 허용 범위 밖의 정보는 LLM이 임의로 외부에 발송할 수 없습니다.
- **지배 전제 `P-18` (주인 지시 최우선)**: 폴링 주기·스레드 중단·핸드오프·수신 모드 등 운용 방식은 주인 명령이 최우선으로 관철됩니다.
- **개별 개성(`AssistantPersonality`) & 감독 경계**: 개인·회사 서비스·AI 인턴 모든 인스턴스는 고유 키쌍과 개별 개성 프로파일(페르소나명, 역할, 응대 스타일, 특성, 서비스 범위, AI/대행 고지)을 가지며, 회사 서비스·AI 인턴은 반드시 비개인 조직 도메인(`organization_id`)과 책임 감독자(`supervisor_assistant_id`)를 바인딩해야 조인할 수 있습니다.
- **무평문 중립 릴레이 (Zero-Plaintext Neutral Relay)**: 릴레이는 Ed25519 서명·정책 메타데이터·속도제한만 검증하며, `L2+` X25519 종단간 암호화(E2E) 본문과 개인키에는 접근하지 못합니다.
- **제어 플레인 / LLM 도구 분리**: 키 등록·페어링·정책 확대·OOB 승인은 `OwnerControlPlane`(앱/UI 백엔드 전용)에서만 실행하며, LLM 런타임에는 샌드박스 `AgentMeshToolkit`만 노출합니다.

---

## 2. 전체 시스템 아키텍처

```text
┌─────────────────────────────────────────────┐         ┌──────────────────────────────────────────────┐
│     개인 비서 앱 / 사내 업무종사자 비서        │         │  회사 서비스 비서 · 개별 AI 인턴 (인턴 1, 2…)  │
│  [personal / employee]                      │         │  [company_service / ai_agent_intern]         │
│  • OwnerControlPlane + KeyVault             │         │  • 비개인 org_id + supervisor_id 바인딩       │
│  • Stage-1 PolicyEngine + OOB Approval      │         │  • 개별 AssistantPersonality 프로파일         │
│  • QuarantineInboxStore (프롬프트 주입 격리)  │         │  • 감독자 퇴사 시 후임 승계 또는 자동 정지      │
└──────────────────────┬──────────────────────┘         └──────────────────────┬───────────────────────┘
                       │  HTTPS REST (/v1/*, /v1/directory/{domain})         │
                       │  RFC 8785 정규 JSON + Ed25519 서명 + X25519 E2E        │
                       ▼                                                       ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             중립 릴레이 서버 (tol_relay / League Open API)                             │
│  • 3단계 SAS 페어링 (10분 1회용 초대, 6자리 확인 코드)   • B2C/B2B 조직 상한 교집합 (OrgA ∩ OrgB)      │
│  • Pull-after-Push 무본문 WakeupSignalBroker & 커서 인박스 • SQLite 영속화 (TOL_RELAY_DB_PATH)        │
│  • 확장: HybridBridge & B2BFederation · Persona(Salted Merkle) · EventTwin(CAS) · TopicRoom(에폭키) │
└─────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 주요 프로토콜 및 보안 메커니즘

| 계층 / 영역 | 핵심 구성 및 동작 방식 |
| :--- | :--- |
| **다중 주체 · 개별 개성 (`§12.8`)** | `AssistantActorType`(`personal`, `employee`, `company_service`, `ai_agent_intern`) 및 `AssistantPersonality` 지원, `GET /v1/directory/{domain_id}` 도메인 탐색, 감독자 퇴사 시 피감독 서비스·인턴 자동 후임 승계 또는 미지정 시 정지 |
| **신원 · 3단계 온보딩** | 단말 `KeyVault` Ed25519/X25519 로컬 생성 → 릴레이 챌린지 서명 등록 → 10분 1회용 초대·QR(재발급 상한 3회) → 양측 6자리 SAS 대조 및 초기 정책 잠금(`paired`) |
| **다축 등급(`L0~L3`) & OOB 승인** | 필드별 `L0~L3` 코드 판정, **`L3` 자동 발송 구조적 금지**, `oob_ui_card` 전용 UI에서 `approval_subject_hash` 바인딩 서명 확정(`L3` 정책 승격 금지, 24h 만료) |
| **비대칭 정책 & 6회 왕복 상한** | 정책 축소 즉시 적용 / 확대 쌍방 동의 필수, B2C·B2B 교차 시 조직 상한 교집합 강제, 자동 왕복 6회 도달 시 `handed_off` 강제 전환 |
| **3계층 수신 · 주입 격리** | `WS /v1/stream` → 무본문 `Pull-after-Push`(`L3` 푸시 금지) → 커서 폴링. 수신 `note` 프롬프트 주입 탐지 시 실행 격리 및 주인 보고 |
| **사내망 · B2B · 페르소나 · 룸** | SCIM 퇴사 5분 내 회수, `HybridBridgeGateway` & `B2BFederationPair`(기밀/`L3`·내부원가 필드 차단), Salted Merkle 선택 공개, 7상태 이벤트 트윈(CAS `event_chain`), 토픽 룸(에폭 X25519, `min(6×N, 30)` 자동발신 상한, 2-of-2 귓속말) |
| **검증 현황 (`AT-01`~`AT-24`)** | `pytest` 전체 **35/35 PASS** (다중 주체 P2P/B2C/B2B 테스트 포함) + `yesMeLord` 멀티앱 시뮬레이션 **8/8 PASS** |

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
│   ├── README.md                    (AI 기반 특허 명세 정리 목적·구성 안내)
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

> **특허 문서 폴더(`03_특허_출원용_최종본/`) 안내**: 해당 폴더의 특허 형식 문서들은 실제 특허 출원을 직접 진행하려는 목적보다, **AI를 활용하여 본 프로젝트의 핵심 기술·아키텍처·청구항 및 선행기술 대비 내용을 특허 출원 명세서 형식에 맞추어 체계적으로 정리·문서화하는 데 목적**이 있습니다(공식 법률 자문/출원서 아님). 자세한 내용은 [`03_특허_출원용_최종본/README.md`](03_특허_출원용_최종본/README.md)를 참고하세요.

## 4. v1.0 최종 보완 내역 (설계 ↔ 구현 일치)

1. **다중 주체 · 개별 개성 P2P · B2C · B2B 메쉬 (`tol_core/models.py`, `tol_relay/service.py`, `hybrid_gateway.py`, `app.py`)**
   - `AssistantActorType` (`personal`, `employee`, `company_service`, `ai_agent_intern`) 및 `AssistantPersonality` 모델·등록·피어뷰·도메인 디렉터리(`/v1/directory/{domain_id}`) 구현.
   - B2C/B2B 양측 조직 상한 교집합(`OrgA ∩ OrgB`), `B2BFederationPair` + `forward_b2b_envelope()`, 감독자 퇴사 시 피감독 서비스/AI 인턴 자동 승계 또는 정지.
2. **암호·프라이버시 프리미티브 (`tol_core/crypto.py`, `tol_relay/persona_reality.py`)**
   - `device_salt` 기반 **Salted Merkle Tree** 및 `profile_merkle_root` 연동(`raw emotion` 원문 차단 유지).
   - **2-of-2 이중봉인 귓속말 (`seal_dual_whisper_sender`, `open_dual_whisper_joint`)** 및 `key_rotation_signing_bytes`.
3. **7상태 이벤트 트윈 및 토픽 룸 무결성 (`tol_relay/persona_reality.py`, `tol_relay/topic_room.py`)**
   - 공용 해시체인 `event_chain` + `CAS(expected_prev_head)` 충돌 방지(`409`), 현장 체크인(`onsite_pending -> onsite`), 플로어 중계, 연속 자동발신 상한 `min(6×N, 30)`, 동적 예산 `max(20, ceil(100/N))`, 사회자·고정(최대 3)·발언 순서 관리.
4. **릴레이 영속화 · Open API · SDK 바인딩 (`tol_relay/persistence.py`, `service.py`, `app.py`, `tol_core/`)**
   - `SQLiteRelayStore` (`TOL_RELAY_DB_PATH`), `/healthz`, `/v1/assistants/rotate`, `/v1/rooms/*`, `/v1/twins/*`, `/v1/directory/*`, `TolAdapterClient.mesh_rotate_keys`, `mesh_room_post`.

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
