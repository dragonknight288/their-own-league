# yesMeLord 듀얼·트라이 앱 그들만의리그(TOL) 테스트베드 시뮬레이션 리포트

- **실행 시각 (UTC)**: `2026-12-08T05:54:57+00:00`
- **종합 결과**: **`8/8 SCENARIOS PASSED`**
- **연동 대상**: `C:\Data\Projects\yesMeLord` (`yml.api.app`, `yml.league.service`, `DbVault`/`DbStore`, Gatekeeper `/vm-api/tools/*`) + `their_own_league` (`league_relay`) + `tol_core.AssistantMeshSDK` / `tol_relay`

## 1. 테스트베드 아키텍처 (물리적 앱 분리)

각 `yesMeLord` 앱 노드는 DB, Fernet 암호화 키, JWT 시크릿, 내부 VM 토큰을 서로 전혀 공유하지 않는 **독립 FastAPI 인스턴스**이며 오직 중립 릴레이 HTTP/ASGI 경유로만 통신합니다.

```text
┌──────────────────────────────┐        ┌──────────────────────────────┐
│  yesMeLord App #1 (Lee)      │        │  yesMeLord App #2 (Minsu)    │
│  - DB: yml_lee.db            │        │  - DB: yml_minsu.db          │
│  - Vault: Fernet Key #1      │        │  - Vault: Fernet Key #2      │
│  - VM Agent: 10.77.0.x       │        │  - VM Agent: 10.78.0.x       │
└──────────────┬───────────────┘        └──────────────┬───────────────┘
               │ TLS/HTTP (/v1/*)                      │ TLS/HTTP (/v1/*)
               └───────────────► ┌─────────────────────┴─────────┐
                                 │ Neutral League Relay (relay.db) │
                                 │ (본문 미열람 · E2E 암호문/해시)   │
                                 └──────────────▲──────────────────┘
                                                │
                               ┌────────────────┴───────────────┐
                               │  yesMeLord App #3 (Jiwoo)      │
                               │  - DB: yml_jiwoo.db / Key #3   │
                               └────────────────────────────────┘
```

## 2. 시나리오 실행 요약

| ID | 시나리오 | 결과 | 소요(ms) | 검증 요약 |
| :--- | :--- | :---: | :---: | :--- |
| `SC-01` | 독립 yesMeLord 인스턴스 격리 · 3단계 온보딩 · SAS 오입력 차단 | **PASS** | `7337.6` | 2개 독립 yesMeLord 인스턴스 격리 및 6자리 SAS 페어링(pair_01a25437-aa7f-7617-836b-5f2a995764ee)·초회 승인 개통 검증 완료 |
| `SC-02` | 시나리오 A: E2E 암호화 기반 L2 자동 일정 조율(schedule.negotiate → counter → accept) | **PASS** | `7068.3` | 시나리오 A: E2E 암호화 L2 빈 시간대 조율 및 3턴 합의(thread=01a25437-c9e4-7146-b27d-46a38fad7977) 완료 |
| `SC-03` | 시나리오 B: L2 위치 공유 대역 외 승인 카드(승인 · 거절 양방향 분기) | **PASS** | `8067.7` | 시나리오 B: 대역 외(OOB) 승인 카드 승인(해시·감사 바인딩) 및 거절(decline 반환·비노출) 검증 완료 |
| `SC-04` | 시나리오 C: L1 자동 공유 후 L3(전화번호) 민감정보 요청 자동 차단 및 사람 인계 | **PASS** | `4568.0` | 시나리오 C: L1 자동 공유 후 L3 전화번호 요청 즉시 에이전트 차단·주인 인계(thread=01a25437-fbc5-7873-b6c1-6ad49843c8d1) 완료 |
| `SC-05` | 프롬프트 주입 격리 방어(AT-09) 및 변조 릴레이 봉투 서명 검증 차단(AT-02) | **PASS** | `3751.5` | 프롬프트 주입 격리 보고 및 변조 릴레이 봉투 Ed25519 검증 거부·감사 기록 완료 |
| `SC-06` | 비대칭 정책 변경(AT-05) · 6회 왕복 한도(AT-08) · 503 복구(AT-03) · 429 비대기열 제어 | **PASS** | `3666.3` | 비대칭 정책 변경 · 목적 바인딩 · 6회 자동 왕복 핸드오프 · 503 재시도 복구 · 429 비대기열 차단 검증 완료 |
| `SC-07` | 3개 독립 yesMeLord 앱 토픽 룸(§16): E2E 에폭 재키·천장 차단·해시체인 무결성 | **PASS** | `4161.5` | 3개 독립 yesMeLord 앱 간 토픽 룸(room_01a25438-26d9-7e5d-b605-50fd950365aa) E2E 에폭 키 재분배·천장 통제·체인 검증 완료 |
| `SC-08` | tol_core AssistantMeshSDK + tol_relay 양측 yesMeLord 노드 통합 시뮬레이션 | **PASS** | `351.4` | tol_core AssistantMeshSDK 기반 양측 yesMeLord 노드 E2E·OOB·격리·모드 제어 시뮬레이션(pair_01a25438-2b73-7467-a215-15b68cb647f0) 완료 |

## 3. 시나리오별 상세 로그 및 텔레메트리

### SC-01. 독립 yesMeLord 인스턴스 격리 · 3단계 온보딩 · SAS 오입력 차단 (`PASS`, `7337.6 ms`)

- **결과 요약**: 2개 독립 yesMeLord 인스턴스 격리 및 6자리 SAS 페어링(pair_01a25437-aa7f-7617-836b-5f2a995764ee)·초회 승인 개통 검증 완료
  1. Verified cross-app JWT isolation (HTTP 401 on wrong app instance)
  2. Verified independent Fernet Vault isolation and gAAAA sealed storage
  3. Verified neutral relay /v1/platforms registration for yesmelord
  4. Verified unpaired mesh.send blocked with not_paired
  5. Completed 3-step SAS pairing (pair_01a25437-aa7f-7617-836b-5f2a995764ee) + OOB first-message greeting approval
- **관측 텔레메트리**: `{"pairing_id": "pair_01a25437-aa7f-7617-836b-5f2a995764ee", "lee_assistant_id": "mesh_gs7xztep5e4ibjlw", "minsu_assistant_id": "mesh_rqmeksr7bxqcgoqa"}`

### SC-02. 시나리오 A: E2E 암호화 기반 L2 자동 일정 조율(schedule.negotiate → counter → accept) (`PASS`, `7068.3 ms`)

- **결과 요약**: 시나리오 A: E2E 암호화 L2 빈 시간대 조율 및 3턴 합의(thread=01a25437-c9e4-7146-b27d-46a38fad7977) 완료
  1. app_lee VM agent sent L2 schedule.negotiate (thread=01a25437-c9e4-7146-b27d-46a38fad7977)
  2. Verified neutral relay stores X25519+AES-GCM E2E ciphertext only
  3. app_minsu VM agent polled E2E envelope and replied with counter
  4. Thread reached terminal 'agreed' state across both isolated yesMeLord apps
- **관측 텔레메트리**: `{"thread_id": "01a25437-c9e4-7146-b27d-46a38fad7977", "message_sequence": ["out", "in", "out"]}`

### SC-03. 시나리오 B: L2 위치 공유 대역 외 승인 카드(승인 · 거절 양방향 분기) (`PASS`, `8067.7 ms`)

- **결과 요약**: 시나리오 B: 대역 외(OOB) 승인 카드 승인(해시·감사 바인딩) 및 거절(decline 반환·비노출) 검증 완료
  1. Held L2 departure_neighborhood in Out-of-Band approval card before signing
  2. Verified approved=True relay record and delivery of '성수동' to app_minsu
  3. Verified OOB rejection sends decline and leaks zero location data
- **관측 텔레메트리**: `{"approved_relay_seq": 4}`

### SC-04. 시나리오 C: L1 자동 공유 후 L3(전화번호) 민감정보 요청 자동 차단 및 사람 인계 (`PASS`, `4568.0 ms`)

- **결과 요약**: 시나리오 C: L1 자동 공유 후 L3 전화번호 요청 즉시 에이전트 차단·주인 인계(thread=01a25437-fbc5-7873-b6c1-6ad49843c8d1) 완료
  1. app_lee auto-shared L1 picnic_items to app_minsu
  2. Blocked L3 phone_number query from Lee's VM agent and escalated to Lord Lee
  3. Verified VM agent send denied with thread_handed_off
  4. Lord Lee closed thread with human handoff; zero phone PII crossed the relay
- **관측 텔레메트리**: `{"thread_id": "01a25437-fbc5-7873-b6c1-6ad49843c8d1"}`

### SC-05. 프롬프트 주입 격리 방어(AT-09) 및 변조 릴레이 봉투 서명 검증 차단(AT-02) (`PASS`, `3751.5 ms`)

- **결과 요약**: 프롬프트 주입 격리 보고 및 변조 릴레이 봉투 Ed25519 검증 거부·감사 기록 완료
  1. Quarantined prompt-injection payload away from VM agent and alerted Lord Lee
  2. Rejected relay-tampered envelope on Ed25519 check and recorded league.inbound_rejected
- **관측 텔레메트리**: `{"tampered_seq": 4}`

### SC-06. 비대칭 정책 변경(AT-05) · 6회 왕복 한도(AT-08) · 503 복구(AT-03) · 429 비대기열 제어 (`PASS`, `3666.3 ms`)

- **결과 요약**: 비대칭 정책 변경 · 목적 바인딩 · 6회 자동 왕복 핸드오프 · 503 재시도 복구 · 429 비대기열 차단 검증 완료
  1. Verified policy widening L1->L2 required signed peer consent
  2. Verified purpose_mismatch block and 6 auto round-trips handed-off
  3. Recovered from HTTP 503 relay outage via league_tick keeping idempotency (01a25438-1980-7a18-ab0f-924a13823505)
  4. Verified unilateral narrowing, HTTP 429 notification, and zero auto-queueing
- **관측 텔레메트리**: `{"queued_recovered_envelope": "01a25438-1980-7a18-ab0f-924a13823505", "rate_limit_next_at": "2026-12-08T06:54:51Z"}`

### SC-07. 3개 독립 yesMeLord 앱 토픽 룸(§16): E2E 에폭 재키·천장 차단·해시체인 무결성 (`PASS`, `4161.5 ms`)

- **결과 요약**: 3개 독립 yesMeLord 앱 간 토픽 룸(room_01a25438-26d9-7e5d-b605-50fd950365aa) E2E 에폭 키 재분배·천장 통제·체인 검증 완료
  1. 3 separate yesMeLord apps joined Topic Room room_01a25438-26d9-7e5d-b605-50fd950365aa with host E2E epoch rekey
  2. Verified room E2E ciphertext storage, L1 ceiling enforcement, and 3-app ledger verification
- **관측 텔레메트리**: `{"room_id": "room_01a25438-26d9-7e5d-b605-50fd950365aa"}`

### SC-08. tol_core AssistantMeshSDK + tol_relay 양측 yesMeLord 노드 통합 시뮬레이션 (`PASS`, `351.4 ms`)

- **결과 요약**: tol_core AssistantMeshSDK 기반 양측 yesMeLord 노드 E2E·OOB·격리·모드 제어 시뮬레이션(pair_01a25438-2b73-7467-a215-15b68cb647f0) 완료
  1. Paired dual yesMeLord AssistantMeshSDK nodes over HttpRelayTransport (pair_01a25438-2b73-7467-a215-15b68cb647f0)
  2. Verified L3 OOB UI card gating, chat-channel block, and E2E send
  3. Verified WakeupSignal L3 suppression + QuarantineInboxStore purpose isolation
- **관측 텔레메트리**: `{"pairing_id": "pair_01a25438-2b73-7467-a215-15b68cb647f0"}`
