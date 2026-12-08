# Their Own League (`그들만의리그`)

Consent-based coordination relay network, patent specification (KIPO-ready), unified v1.0 architecture design, and modular Python reference implementation (`tol_core` & `tol_relay`).

## Deliverables Overview

| Deliverable | Path | Description |
| :--- | :--- | :--- |
| **Patent Specification (KIPO Filing)** | [특허 명세서_출원제출용_최종본.docx](특허%20명세서_출원제출용_최종본.docx) | Formal Korean patent specification (`【명세서】`, `【발명의 명칭】`, `【발명의 내용】`, `【발명을 실시하기 위한 구체적인 내용】` with `【0001】` paragraphing, `【특허청구범위】` Claims 1–52, `【요약서】`, `【도면】` Figures 1–13). Fixed dependency/subject issues in Claims 26, 34, 43, 44, 46–48; added Claims 49–52; removed all internal meeting tags. |
| **Core + 4-Divisional Patent Package** | [claude/출원_패키지_가이드_및_청구항_대응표.md](claude/출원_패키지_가이드_및_청구항_대응표.md) | Split prosecution package: Core Parent (`claude/특허출원 명세서 (코어 본출원).docx`, Claims 1–37, `【0001】..【0267】`, 15 figs) + 4 clean claim drafts + **4 complete standalone divisional KIPO specs** (`특허출원 명세서 (분할1~4_*_완전체).docx`: Enterprise/Hybrid 8 claims, Persona/Merkle 9 claims, Reality/Twin 9 claims, Topic Room 14 claims). |
| **Patent Prosecution Companion** | [특허 출원 참고자료 및 선행기술 대비표.docx](특허%20출원%20참고자료%20및%20선행기술%20대비표.docx) | Prior-art comparison table, KIPRIS 2nd search report (`KR 10-2026-0076355` defense notes), filing & divisional strategy, and pre-filing checklist. |
| **Architecture Design v1.0 Final** | [설계서 v1.0 최종본.docx](설계서%20v1.0%20최종본.docx) | Unified §1–§18 design specification + Appendices A–D, 5 architecture diagrams, 3-tier delivery initiation, RFC 8785 signing vectors (`A.8`), resolved `OD-04` (10m 1-time invite) / `OD-T1~T5` / `AS-Q14`, and module mapping (`A.9`). |
| **Assistant App Deployment Guide** | [비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md](비서앱_그들만의리그_배포_및_연동_가이드_v1.0.md) · [docx](비서앱_그들만의리그_배포_및_연동_가이드_v1.0.docx) | Step-by-step deployment & integration guide for Muse / yesMeLord / 3rd-party assistant apps (`tol-core` SDK embedding, 5 mandatory security controls, relay deployment, conformance testing, Enterprise/Hybrid/AIOps/Persona/Twin/Topic Room extensions, `AT-01..AT-24`). |
| **Core Protocol SDK (`tol-core`)** | `tol_core/` | Complete Assistant App SDK (`AssistantMeshSDK`): Ed25519/X25519/AES-GCM crypto, RFC 8785 canonical JSON, `EncryptedFileKeyVault` (PBKDF2+AES-256-GCM & 24h overlap rotation), `HttpRelayTransport` (5xx backoff & `429`), `QuarantineInboxStore`, `ApprovalCardManager` (OOB cards), `DeliveryManager`, and `OwnerControlPlane` / `AgentMeshToolkit` separation. |
| **Neutral Relay & Extensions** | `tol_relay/` | FastAPI REST + WebSocket relay (`/v1/*`, `/v1/stream`), Enterprise IdP/SCIM + Hybrid Bridge Gateway, Persona & 7-state Event Twin engines, Pull-after-Push Wakeup Broker, Topic Room epoch-key mesh, Ledger Governance & 1h Recovery Scan, and Conformance runner. |
| **Dual `yesMeLord` Testbed & Simulation** | [testbed/](testbed/) · [SIMULATION_REPORT.md](testbed/SIMULATION_REPORT.md) | Separated multi-instance `yesMeLord` FastAPI testbed (`yml_lee.db`, `yml_minsu.db`, `yml_jiwoo.db`) communicating over neutral relay (`relay.db`) + 8 real-world E2E scenarios (`SC-01..SC-08`). |

## Verification

```powershell
# Run dual yesMeLord testbed simulation (8 real-world E2E scenarios + report)
.\.venv\Scripts\python.exe -m testbed.run_simulation

# Run full test suite (protocol, AT-01..AT-24, HTTP/WS, Topic Room, Ledger, SDK, dual yesMeLord testbed & .docx audits)
.\.venv\Scripts\python.exe -m pytest -v

# Regenerate all .docx deliverables
.\.venv\Scripts\python.exe scripts/generate_docs.py

# Start the League Open API relay server
.\.venv\Scripts\python.exe -m uvicorn tol_relay.app:create_app --factory --reload
```

## Assistant App SDK Quickstart (`tol_core`)

Embed `AssistantMeshSDK` inside **Muse**, **yesMeLord**, or any MCP / LLM assistant runtime with strict control-plane vs. agent-tool isolation:

```python
from tol_core import AssistantMeshSDK

with AssistantMeshSDK.from_encrypted_vault(
    vault_path="./secrets/muse_vault.json",
    passphrase="owner-vault-passphrase",
    base_url="https://relay.example.com",
    quarantine_db_path="./data/mesh_inbound.db",
    platform_id="muse",
) as sdk:
    # 1. Owner Control Plane (authenticated app UI backend only; LLM cannot call)
    sdk.control_plane.register_assistant("Muse Assistant")
    invite = sdk.control_plane.create_invite("Meeting sync")
    # Peer accepts & both owners confirm 6-digit SAS out-of-band...

    # 2. Agent Runtime Toolkit (LLM tool calling / OpenAI / Anthropic / MCP schemas)
    tools = sdk.agent_tools.get_tool_schemas(format="openai")
    res = sdk.agent_tools.call_tool(
        "mesh_send",
        {
            "to": "mesh_peer_id",
            "msg_type": "propose",
            "payload": {"proposal_kind": "sync", "options": ["14:00"]},
            "declared_level": "L1",
            "purpose_code": "scheduling",
            "e2e_encrypt": True,
        },
    )

    # 3. L3 or sensitive drafts pause for an Out-of-Band UI Approval Card
    for card in sdk.control_plane.list_pending_approvals():
        sdk.control_plane.approve_and_send_card(card.card_id, approver_id="owner_id")

    # 4. Safe inbound polling (<untrusted_mesh_data> + prompt-injection quarantine)
    inbound = sdk.agent_tools.call_tool("mesh_poll")
```
