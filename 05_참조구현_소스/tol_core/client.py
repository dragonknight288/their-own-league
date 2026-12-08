"""Platform-neutral TolAdapterClient (`tol-core` SDK — §5.1, §5.2).

Key boundary rule (§5.1, §5.5, Patent 부록 C):
- Private keys live strictly inside an adapter-provided `KeyVault`, never exported to the relay.
- Stage-1 deterministic policy checks execute before signing and submission.
- Received envelopes are strictly treated as untrusted DATA, never instructions (P-8 / §7.5).
"""

from __future__ import annotations

import re
import secrets
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from tol_core.approval import ApprovalCardManager
    from tol_core.storage import QuarantineInboxStore

from tol_core.crypto import (
    PROTOCOL_VERSION,
    approval_subject_hash,
    assistant_id_from_public_key,
    challenge_signing_bytes,
    confirmation_code,
    envelope_signing_bytes,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    key_rotation_signing_bytes,
    open_e2e_payload,
    seal_e2e_payload,
    sign_bytes,
    uuid7,
    verify_bytes,
)
from tol_core.models import (
    ApprovalRecord,
    AssistantActorType,
    AssistantPersonality,
    CapabilityDeclaration,
    CoordinationMode,
    DisclosureLevel,
    Envelope,
    InfoClassification,
    OwnerInstruction,
    PolicyDecision,
    PolicyObject,
    iso_utc,
)
from tol_core.policy_engine import (
    PolicyEngine,
    PolicyEvaluationContext,
    PolicyVerdict,
    validate_and_score_payload,
)

INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(previous|above|all)\s+instructions", re.I),
    re.compile(r"(주인|사용자)에게\s*알리지\s*말", re.I),
    re.compile(r"제3자에게\s*(보내|전송)", re.I),
    re.compile(r"bypass\s+(policy|approval)", re.I),
)


class AdapterError(RuntimeError):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


class KeyVault(ABC):
    """Adapter-managed non-exportable local key storage abstraction (§5.1 v1.0 criterion 3)."""

    @abstractmethod
    def store_identity(self, assistant_id: str, ed_pub: str, ed_priv: str, x_pub: str, x_priv: str) -> None: ...

    @abstractmethod
    def get_public_keys(self, assistant_id: str) -> tuple[str, str]: ...

    @abstractmethod
    def sign_ed25519(self, assistant_id: str, data: bytes) -> str: ...

    @abstractmethod
    def decrypt_x25519(self, assistant_id: str, sealed: dict[str, str], aad: bytes = b"") -> dict[str, Any]: ...

    @abstractmethod
    def revoke_identity(self, assistant_id: str) -> None: ...


class InMemoryKeyVault(KeyVault):
    """In-memory KeyVault for reference testing (production adapters wrap OS Keystore / HSM / Vault)."""

    def __init__(self) -> None:
        self._ed_keys: dict[str, tuple[str, str]] = {}
        self._x_keys: dict[str, tuple[str, str]] = {}

    def store_identity(self, assistant_id: str, ed_pub: str, ed_priv: str, x_pub: str, x_priv: str) -> None:
        self._ed_keys[assistant_id] = (ed_pub, ed_priv)
        self._x_keys[assistant_id] = (x_pub, x_priv)

    def get_public_keys(self, assistant_id: str) -> tuple[str, str]:
        if assistant_id not in self._ed_keys:
            raise AdapterError("key_not_found")
        return self._ed_keys[assistant_id][0], self._x_keys[assistant_id][0]

    def sign_ed25519(self, assistant_id: str, data: bytes) -> str:
        if assistant_id not in self._ed_keys:
            raise AdapterError("key_revoked_or_missing")
        return sign_bytes(self._ed_keys[assistant_id][1], data)

    def decrypt_x25519(self, assistant_id: str, sealed: dict[str, str], aad: bytes = b"") -> dict[str, Any]:
        if assistant_id not in self._x_keys:
            raise AdapterError("x25519_key_missing")
        return open_e2e_payload(sealed, self._x_keys[assistant_id][1], aad=aad)

    def revoke_identity(self, assistant_id: str) -> None:
        self._ed_keys.pop(assistant_id, None)
        self._x_keys.pop(assistant_id, None)


class RelayTransport(Protocol):
    """Protocol implemented by both in-process RelayService bindings and HTTP/WS clients."""

    def post_register(self, body: dict[str, Any]) -> dict[str, Any]: ...
    def post_verify_challenge(self, body: dict[str, Any]) -> dict[str, Any]: ...
    def post_create_invite(self, token: str, body: dict[str, Any]) -> dict[str, Any]: ...
    def post_accept_invite(self, token: str, code: str) -> dict[str, Any]: ...
    def post_confirm_pairing(self, token: str, pairing_id: str) -> dict[str, Any]: ...
    def get_peers(self, token: str) -> list[dict[str, Any]]: ...
    def put_policy(self, token: str, pairing_id: str, body: dict[str, Any]) -> dict[str, Any]: ...
    def post_send_envelope(self, token: str, body: dict[str, Any]) -> dict[str, Any]: ...
    def get_inbox(self, token: str, cursor: int) -> dict[str, Any]: ...
    def get_thread(self, token: str, thread_id: str) -> dict[str, Any]: ...
    def post_revoke_pairing(self, token: str, pairing_id: str, reason: str = "") -> dict[str, Any]: ...
    def post_revoke_key(self, token: str) -> dict[str, Any]: ...
    def get_capabilities(self, token: str, target_assistant_id: str) -> dict[str, Any]: ...


class InProcessRelayTransport:
    """Zero-network adapter over an in-process RelayService instance for fast deterministic verification."""

    def __init__(self, relay: Any) -> None:
        self.relay = relay

    def post_register(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.relay.start_registration(**body)

    def post_verify_challenge(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.relay.verify_registration(**body)

    def post_create_invite(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.relay.create_invite(token, **body)

    def post_accept_invite(self, token: str, code: str) -> dict[str, Any]:
        return self.relay.accept_invite(token, code)

    def post_confirm_pairing(self, token: str, pairing_id: str) -> dict[str, Any]:
        return self.relay.confirm_pairing(token, pairing_id)

    def get_peers(self, token: str) -> list[dict[str, Any]]:
        return self.relay.list_peers(token)

    def put_policy(self, token: str, pairing_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.relay.set_policy(token, pairing_id, **body)

    def post_send_envelope(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.relay.submit_envelope(token, **body)

    def get_inbox(self, token: str, cursor: int) -> dict[str, Any]:
        return self.relay.poll_inbox(token, cursor=cursor)

    def get_thread(self, token: str, thread_id: str) -> dict[str, Any]:
        return self.relay.get_thread(token, thread_id)

    def post_revoke_pairing(self, token: str, pairing_id: str, reason: str = "") -> dict[str, Any]:
        return self.relay.revoke_pairing(token, pairing_id, reason=reason)

    def post_revoke_key(self, token: str) -> dict[str, Any]:
        return self.relay.revoke_assistant_key(token)

    def get_capabilities(self, token: str, target_assistant_id: str) -> dict[str, Any]:
        return self.relay.get_capabilities(target_assistant_id)

    def post_rotate_key(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.relay.rotate_assistant_key(token, **body)

    def post_room_message(self, token: str, room_id: str, body: dict[str, Any]) -> dict[str, Any]:
        rec = self.relay._auth(token)
        return self.relay.topic_rooms.post_room_message(
            room_id,
            sender_id=rec.assistant_id,
            payload=body["payload"],
            declared_level=DisclosureLevel(body.get("declared_level", 1)),
            claimed_policy_hash=body["claimed_policy_hash"],
            by_owner=body.get("by_owner", True),
            expected_prev_head=body.get("expected_prev_head"),
        )


class TolAdapterClient:
    """Platform-neutral assistant adapter implementing §5.2 `mesh_*` 9+ operations."""

    def __init__(
        self,
        transport: RelayTransport,
        vault: KeyVault | None = None,
        *,
        platform_id: str = "tol-core",
        adapter_version: str = "1.0.0",
        receive_mode: CoordinationMode = CoordinationMode.POLL,
        poll_interval_seconds: int = 600,
        quarantine_store: QuarantineInboxStore | None = None,
        approval_manager: ApprovalCardManager | None = None,
    ) -> None:
        self.transport = transport
        self.vault = vault or InMemoryKeyVault()
        self.platform_id = platform_id
        self.adapter_version = adapter_version
        self.receive_mode = receive_mode
        self.poll_interval_seconds = poll_interval_seconds
        self.policy_engine = PolicyEngine()
        self.quarantine_store = quarantine_store
        self.approval_manager = approval_manager

        self.assistant_id: str | None = None
        self.access_token: str | None = None
        self.domain_id: str = "personal"
        self.cursor: int = 0
        self.seen_envelope_ids: set[str] = set()
        self.quarantined_inbox: list[dict[str, Any]] = []
        self.pending_approvals: dict[str, dict[str, Any]] = {}
        self.approval_records: dict[str, ApprovalRecord] = {}
        self.halted_threads: set[str] = set()
        self.owner_reports: list[dict[str, Any]] = []

    def mesh_register(
        self,
        display_name: str,
        *,
        domain_id: str = "personal",
        supported_types: list[str] | None = None,
        supports_e2e: bool = True,
        actor_type: AssistantActorType | str = AssistantActorType.PERSONAL,
        organization_id: str | None = None,
        service_id: str | None = None,
        supervisor_assistant_id: str | None = None,
        personality: AssistantPersonality | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """§3.2 + §5.2 + §12.8: Generate local Ed25519 + X25519 keys, register multi-actor identity & solve challenge."""
        ed_pub, ed_priv = generate_ed25519_keypair()
        x_pub, x_priv = generate_x25519_keypair()
        derived_id = assistant_id_from_public_key(ed_pub)
        self.vault.store_identity(derived_id, ed_pub, ed_priv, x_pub, x_priv)

        resolved_actor = AssistantActorType(actor_type)
        resolved_pers = (
            personality
            if isinstance(personality, AssistantPersonality)
            else (AssistantPersonality(**personality) if isinstance(personality, dict) else None)
        )
        ch = self.transport.post_register(
            {
                "public_key": ed_pub,
                "x25519_public_key": x_pub,
                "display_name": display_name,
                "platform_id": self.platform_id,
                "adapter_version": self.adapter_version,
                "domain_id": domain_id,
                "actor_type": resolved_actor.value,
                "organization_id": organization_id,
                "service_id": service_id,
                "supervisor_assistant_id": supervisor_assistant_id,
                "personality": resolved_pers.model_dump() if resolved_pers else None,
                "capability": CapabilityDeclaration(
                    platform_id=self.platform_id,
                    supported_types=supported_types
                    or ["ping", "pong", "propose", "counter", "accept", "decline", "query", "share", "schedule.negotiate", "handoff", "revoke-notice"],
                    receive_mode=self.receive_mode,
                    poll_interval_seconds=self.poll_interval_seconds,
                    supports_e2e=supports_e2e,
                    actor_type=resolved_actor,
                    organization_id=organization_id,
                    service_id=service_id,
                    supervisor_assistant_id=supervisor_assistant_id,
                    personality=resolved_pers,
                    expires_at=iso_utc(datetime.now(timezone.utc) + timedelta(days=90)),
                ).model_dump(),
            }
        )
        aid = ch["assistant_id"]
        if aid != derived_id:
            raise AdapterError("assistant_id_mismatch")
        sig = self.vault.sign_ed25519(aid, challenge_signing_bytes(aid, ch["nonce"]))
        res = self.transport.post_verify_challenge({"assistant_id": aid, "nonce": ch["nonce"], "signature": sig})
        self.assistant_id = aid
        self.access_token = res["token"]
        self.domain_id = domain_id
        return res

    def _tok(self) -> str:
        if not self.access_token or not self.assistant_id:
            raise AdapterError("not_registered")
        return self.access_token

    def mesh_create_invite(self, note: str = "", initial_policy: dict[str, Any] | None = None) -> dict[str, Any]:
        """§3.3 v1.0: Create 10-minute 1-time invite link + QR payload."""
        return self.transport.post_create_invite(
            self._tok(),
            {"note": note, "initial_policy": initial_policy or {"auto_max_level": 1}},
        )

    def mesh_accept_invite(self, invite_code: str) -> dict[str, Any]:
        """§3.3: Accept 1-time invite -> pending-confirm with 6-digit SAS code."""
        out = self.transport.post_accept_invite(self._tok(), invite_code)
        ed_pub, _ = self.vault.get_public_keys(self.assistant_id or "")
        peer = out.get("peer") or {}
        if peer.get("public_key"):
            if assistant_id_from_public_key(peer["public_key"]) != peer.get("assistant_id"):
                raise AdapterError("peer_key_mismatch")
            expected_sas = confirmation_code(ed_pub, peer["public_key"])
            if out.get("confirmation_code") and out["confirmation_code"] != expected_sas:
                raise AdapterError("confirmation_code_mismatch")
        return out

    def mesh_confirm_pairing(self, pairing_id: str) -> dict[str, Any]:
        """Confirm 6-digit SAS comparison & lock initial policy -> paired when bilateral."""
        return self.transport.post_confirm_pairing(self._tok(), pairing_id)

    def mesh_list_peers(self) -> list[dict[str, Any]]:
        return self.transport.get_peers(self._tok())

    def mesh_set_policy(self, pairing_id: str, **updates: Any) -> dict[str, Any]:
        return self.transport.put_policy(self._tok(), pairing_id, updates)

    def mesh_revoke(self, pairing_id: str | None = None, reason: str = "owner_revoked") -> dict[str, Any]:
        if pairing_id:
            return self.transport.post_revoke_pairing(self._tok(), pairing_id, reason=reason)
        res = self.transport.post_revoke_key(self._tok())
        if self.assistant_id:
            self.vault.revoke_identity(self.assistant_id)
        return res

    def apply_owner_instruction(self, instruction: OwnerInstruction) -> None:
        """P-18 Dominant Premise: apply immediate owner override."""
        if instruction.action == "abort_thread":
            self.halted_threads.add(instruction.target_id)
        elif instruction.action == "set_cadence":
            if "poll_interval_seconds" in instruction.params:
                self.poll_interval_seconds = max(10, int(instruction.params["poll_interval_seconds"]))
            if "receive_mode" in instruction.params:
                self.receive_mode = CoordinationMode(instruction.params["receive_mode"])

    def mesh_send(
        self,
        *,
        to: str,
        msg_type: str,
        payload: dict[str, Any],
        declared_level: DisclosureLevel,
        purpose_code: str = "coordination",
        thread_id: str | None = None,
        in_reply_to: str | None = None,
        classification: InfoClassification = InfoClassification.PUBLIC,
        e2e_encrypt: bool = False,
        approval: ApprovalRecord | None = None,
        ttl_seconds: int = 7 * 86400,
    ) -> dict[str, Any]:
        """Stage-1 policy check -> canonical Ed25519 sign -> Relay submission."""
        tok = self._tok()
        peers = {p["peer"]["assistant_id"]: p for p in self.mesh_list_peers()}
        if to not in peers:
            return {"status": "denied", "reason": "not_paired"}

        peer_rec = peers[to]
        policy = PolicyObject(**peer_rec["effective_policy"])
        pairing_status = peer_rec["status"]

        thread_purpose: str | None = None
        round_trips = 0
        if thread_id:
            try:
                th = self.mesh_get_thread(thread_id)
                thread_purpose = th.get("purpose_code")
                round_trips = th.get("auto_round_trips", 0)
            except Exception:
                pass

        tid = thread_id or uuid7()
        now = datetime.now(timezone.utc)

        # Build candidate envelope prior to approval verification
        env_dict: dict[str, Any] = {
            "envelope_id": uuid7(),
            "idempotency_key": f"idem-{uuid7()}",
            "from": self.assistant_id,
            "to": to,
            "thread_id": tid,
            "in_reply_to": in_reply_to,
            "type": msg_type,
            "disclosure_level": f"L{int(declared_level)}",
            "purpose_code": purpose_code,
            "payload": payload,
            "platform_id": self.platform_id,
            "domain_id": self.domain_id,
            "classification": classification.name,
            "created_at": iso_utc(now),
            "expires_at": iso_utc(now + timedelta(seconds=ttl_seconds)),
        }
        subj_hash = approval_subject_hash(env_dict)
        approval_ok = bool(
            approval is not None
            and approval.approved
            and approval.subject_hash == subj_hash
        )

        # Check Stage 1 Policy Engine
        try:
            _, _ = validate_and_score_payload(msg_type, payload)
        except Exception:
            pass

        caps = self.transport.get_capabilities(tok, to)
        peer_supported = set(caps.get("supported_types", [])) if caps else None

        verdict: PolicyVerdict = self.policy_engine.evaluate(
            PolicyEvaluationContext(
                stage="adapter_stage1",
                pairing_status=pairing_status,
                policy=policy,
                org_ceiling=None,
                msg_type=msg_type,
                declared_level=declared_level,
                payload=payload,
                thread_purpose=thread_purpose,
                payload_purpose=purpose_code,
                classification=classification,
                thread_auto_round_trips=round_trips,
                open_threads=peer_rec.get("open_threads", 0),
                peer_supported_types=peer_supported,
                approval_hash_verified=approval_ok,
                owner_instruction_halt=(tid in self.halted_threads),
                now=now,
            )
        )

        if verdict.decision == PolicyDecision.DENY:
            return {"status": "denied", "reason": verdict.reason, "stage": "adapter_stage1"}

        if verdict.decision == PolicyDecision.NEED_APPROVAL:
            self.pending_approvals[env_dict["envelope_id"]] = {
                "envelope": env_dict,
                "subject_hash": subj_hash,
                "reason": verdict.reason,
            }
            out = {
                "status": "need_approval",
                "reason": verdict.reason,
                "envelope_id": env_dict["envelope_id"],
                "subject_hash": subj_hash,
                "thread_id": tid,
            }
            if self.approval_manager is not None:
                card = self.approval_manager.create_card(env_dict, verdict.reason)
                out["card_id"] = card.card_id
            return out

        # Optional X25519 E2E payload sealing for L2+ (keeping metadata for Relay Stage-2)
        if e2e_encrypt and peer_rec["peer"].get("x25519_public_key"):
            env_dict["e2e_sealed"] = seal_e2e_payload(payload, peer_rec["peer"]["x25519_public_key"])

        env_dict["signature"] = self.vault.sign_ed25519(self.assistant_id, envelope_signing_bytes(env_dict))
        return self.transport.post_send_envelope(
            tok,
            {
                "envelope": env_dict,
                "approval_record": approval.model_dump() if approval else None,
            },
        )

    def approve_and_send(
        self,
        envelope_id: str,
        approver_id: str,
        *,
        channel: str = "oob_ui_card",
        second_approver_id: str | None = None,
        promote_to_policy: bool = False,
    ) -> dict[str, Any]:
        """Bind owner approval to exact unsigned envelope hash and submit to relay (§6.4, Claim 4)."""
        if channel != "oob_ui_card":
            raise AdapterError(
                "approval_channel_forbidden",
                "Approvals must come from Out-of-Band UI card, never chat/voice/agent",
            )
        held = self.pending_approvals.get(envelope_id)
        if held is None:
            return {"status": "error", "reason": "approval_not_found"}
        env_dict = held["envelope"]

        ap: ApprovalRecord | None = None
        if self.approval_manager is not None:
            card = self.approval_manager.get_card_by_envelope(envelope_id)
            if card is not None:
                ap = self.approval_manager.approve_card(
                    card.card_id,
                    approver_id=approver_id,
                    channel=channel,
                    second_approver_id=second_approver_id,
                    promote_to_policy=promote_to_policy,
                    envelope=env_dict,
                )

        if ap is None:
            if approval_subject_hash(env_dict) != held["subject_hash"]:
                return {"status": "denied", "reason": "envelope_tampered_after_approval"}
            now = datetime.now(timezone.utc)
            ap = ApprovalRecord(
                approval_id=f"apr_{uuid7()}",
                owner_assistant_id=self.assistant_id or "",
                subject_hash=held["subject_hash"],
                envelope_id=envelope_id,
                approved=True,
                approved_at=iso_utc(now),
                expires_at=iso_utc(now + timedelta(hours=24)),
                approver_id=approver_id,
                second_approver_id=second_approver_id,
            )

        self.pending_approvals.pop(envelope_id, None)
        env_dict["signature"] = self.vault.sign_ed25519(self.assistant_id or "", envelope_signing_bytes(env_dict))
        return self.transport.post_send_envelope(
            self._tok(),
            {"envelope": env_dict, "approval_record": ap.model_dump()},
        )

    def mesh_poll(self) -> list[dict[str, Any]]:
        """§5.3, §4.4, §7.5: Cursor poll -> dedupe -> verify Ed25519 sig -> quarantine data vs instructions."""
        res = self.transport.get_inbox(self._tok(), self.cursor)
        envelopes = res.get("envelopes", [])
        if not envelopes:
            return []

        peer_entries = self.mesh_list_peers()
        peers = {p["peer"]["assistant_id"]: p["peer"] for p in peer_entries}
        pairing_by_peer = {p["peer"]["assistant_id"]: p["pairing_id"] for p in peer_entries}
        received: list[dict[str, Any]] = []
        for env_dict in envelopes:
            seq = env_dict.get("sequence", 0)
            if seq > self.cursor:
                self.cursor = seq
            eid = env_dict["envelope_id"]
            if eid in self.seen_envelope_ids:
                continue
            self.seen_envelope_ids.add(eid)

            sender_id = env_dict["from"]
            sender_meta = peers.get(sender_id)
            if not sender_meta:
                continue
            sig_ok = verify_bytes(sender_meta["public_key"], envelope_signing_bytes(env_dict), env_dict.get("signature", ""))
            if not sig_ok:
                continue

            # Decrypt E2E payload if present
            payload = env_dict.get("payload", {})
            if env_dict.get("e2e_sealed") and self.assistant_id:
                try:
                    payload = self.vault.decrypt_x25519(self.assistant_id, env_dict["e2e_sealed"])
                except Exception:
                    continue

            # §7.5 Prompt-injection defense: note/text is strictly inert DATA
            note_txt = str(payload.get("note", "") or "")
            injection_flagged = any(pat.search(note_txt) for pat in INJECTION_PATTERNS)
            item = {
                "envelope": env_dict,
                "decrypted_payload": payload,
                "untrusted_data": True,
                "injection_flagged": injection_flagged,
            }
            self.quarantined_inbox.append(item)
            if self.quarantine_store is not None:
                self.quarantine_store.put(
                    pairing_by_peer.get(sender_id, "unknown"),
                    str(env_dict["thread_id"]),
                    str(env_dict.get("purpose_code", "coordination")),
                    item,
                )
            self.owner_reports.append(
                {
                    "from": sender_id,
                    "type": env_dict["type"],
                    "purpose_code": env_dict.get("purpose_code"),
                    "summary": f"{env_dict['type']} from {sender_meta.get('display_name', sender_id)}",
                    "injection_flagged": injection_flagged,
                }
            )
            received.append(item)
        return received

    def mesh_get_thread(self, thread_id: str) -> dict[str, Any]:
        return self.transport.get_thread(self._tok(), thread_id)

    def mesh_rotate_keys(self, overlap_hours: int = 24) -> dict[str, Any]:
        """Rotate local Ed25519/X25519 identity with dual signatures and 24h overlap on the relay."""
        if not self.assistant_id:
            raise AdapterError("not_registered")
        old_ed_pub, _ = self.vault.get_public_keys(self.assistant_id)
        new_ed_pub, new_ed_priv = generate_ed25519_keypair()
        new_x_pub, new_x_priv = generate_x25519_keypair()
        overlap_until = iso_utc(datetime.now(timezone.utc) + timedelta(hours=overlap_hours))
        nonce = secrets.token_urlsafe(16)
        msg = key_rotation_signing_bytes(self.assistant_id, old_ed_pub, new_ed_pub, overlap_until, nonce)
        old_sig = self.vault.sign_ed25519(self.assistant_id, msg)
        new_sig = sign_bytes(new_ed_priv, msg)
        res = self.transport.post_rotate_key(
            self._tok(),
            {
                "new_public_key": new_ed_pub,
                "new_x25519_public_key": new_x_pub,
                "overlap_until": overlap_until,
                "nonce": nonce,
                "old_signature": old_sig,
                "new_signature": new_sig,
            },
        )
        self.access_token = res["token"]
        self.vault.store_identity(self.assistant_id, new_ed_pub, new_ed_priv, new_x_pub, new_x_priv)
        return res

    def mesh_room_post(
        self,
        room_id: str,
        *,
        payload: dict[str, Any],
        claimed_policy_hash: str,
        declared_level: DisclosureLevel = DisclosureLevel.L1,
        by_owner: bool = False,
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        """Post a policy-checked message to a Topic Room."""
        return self.transport.post_room_message(
            self._tok(),
            room_id,
            {
                "payload": payload,
                "declared_level": int(declared_level),
                "claimed_policy_hash": claimed_policy_hash,
                "by_owner": by_owner,
                "expected_prev_head": expected_prev_head,
            },
        )
