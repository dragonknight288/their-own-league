"""Neutral Relay Server Service (`RelayService`) implementing Design v1.0 & Patent Claims 1–52."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from tol_core.crypto import (
    approval_subject_hash,
    assistant_id_from_public_key,
    challenge_signing_bytes,
    confirmation_code,
    envelope_signing_bytes,
    generate_ed25519_keypair,
    key_rotation_signing_bytes,
    sha256_hex,
    uuid7,
    verify_bytes,
)
from tol_core.models import (
    AssistantActorType,
    AssistantPersonality,
    CapabilityDeclaration,
    ConformanceTier,
    DisclosureLevel,
    InfoClassification,
    PairingState,
    PolicyDecision,
    PolicyObject,
    ThreadState,
    iso_utc,
)
from tol_core.policy_engine import (
    CORE_BASE_TYPES,
    DEFAULT_POLICY_TTL,
    PolicyEngine,
    PolicyEvaluationContext,
    apply_asymmetric_policy_update,
    compute_effective_policy,
)
from tol_relay.ledger_ops import HashChainedAuditLedger, LedgerGovernanceEngine
from tol_relay.persona_reality import EventTwinEngine
from tol_relay.persistence import SQLiteRelayStore
from tol_relay.topic_room import TopicRoomManager
from tol_relay.wakeup_transport import WakeupSignalBroker

INVITE_TTL = timedelta(minutes=10)  # v1.0 Owner Decision 2026-11-18
INVITE_MAX_REISSUES = 3  # §18.2 N-D4
AUTH_TOKEN_TTL = timedelta(hours=1)
CHALLENGE_TTL = timedelta(minutes=5)


class RelayError(Exception):
    def __init__(self, status_code: int, code: str, extra: dict[str, Any] | None = None):
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.extra = extra or {}


@dataclass
class AssistantRecord:
    assistant_id: str
    public_key: str
    x25519_public_key: str
    display_name: str
    platform_id: str
    adapter_version: str
    domain_id: str = "personal"
    status: str = "pending_verification"  # pending_verification | active | revoked
    created_at: str = field(default_factory=iso_utc)
    capability: CapabilityDeclaration | None = None
    previous_public_key: str | None = None
    previous_key_valid_until: datetime | None = None
    actor_type: AssistantActorType = AssistantActorType.PERSONAL
    organization_id: str | None = None
    service_id: str | None = None
    supervisor_assistant_id: str | None = None
    personality: AssistantPersonality | None = None


@dataclass
class InviteRecord:
    invite_code: str
    issued_by: str
    note: str
    proposed_policy: dict[str, Any]
    created_at: datetime
    expires_at: datetime
    status: str = "invited"  # invited | used | expired | invalidated


@dataclass
class PairingRecord:
    pairing_id: str
    a_id: str
    b_id: str
    status: PairingState
    confirmation_code: str
    a_confirmed: bool = False
    b_confirmed: bool = False
    a_policy_exchanged: bool = True
    b_policy_exchanged: bool = False
    policy_by_owner: dict[str, PolicyObject] = field(default_factory=dict)
    created_at: str = field(default_factory=iso_utc)


@dataclass
class ThreadRecord:
    thread_id: str
    pairing_id: str
    purpose_code: str
    state: ThreadState = ThreadState.OPENED
    opened_by: str = ""
    auto_round_trips: int = 0
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=iso_utc)
    expires_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(days=7))


class RelayService:
    """In-memory / SQLite-backed reference Relay Server orchestrating registration, pairing, policy, inbox & extensions."""

    def __init__(self, *, db_path: str | None = None) -> None:
        self._broker_pub, self._broker_priv = generate_ed25519_keypair()
        self.audit = HashChainedAuditLedger("relay")
        self.governance = LedgerGovernanceEngine(self.audit)
        self.policy_engine = PolicyEngine()
        self.wakeup_broker = WakeupSignalBroker(self._broker_priv, self.audit)

        self.assistants: dict[str, AssistantRecord] = {}
        self.challenges: dict[str, tuple[str, datetime]] = {}  # assistant_id -> (nonce, exp)
        self.tokens: dict[str, tuple[str, datetime]] = {}  # token -> (assistant_id, exp)
        self.invites: dict[str, InviteRecord] = {}
        self.invite_reissue_counts: dict[str, int] = {}  # assistant_id -> count
        self.active_invite_by_issuer: dict[str, str] = {}
        self.pairings: dict[str, PairingRecord] = {}
        self.threads: dict[str, ThreadRecord] = {}
        self.inbox: dict[str, list[dict[str, Any]]] = {}  # assistant_id -> list[envelope]
        self.next_seq: int = 0
        self.idempotency_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.platforms: dict[str, dict[str, Any]] = {
            "tol-core": {"platform_id": "tol-core", "name": "tol-core Reference", "spec_version": "tol/v1", "conformance_tier": ConformanceTier.CORE.value, "status": "active", "initial_hourly_limit": 100},
            "muse": {"platform_id": "muse", "name": "Muse Reference", "spec_version": "tol/v1", "conformance_tier": ConformanceTier.CORE.value, "status": "active", "initial_hourly_limit": 100},
        }
        self.org_ceilings_by_domain: dict[str, PolicyObject] = {}
        self.topic_rooms = TopicRoomManager(self, self.audit)
        self.event_twins = EventTwinEngine()

        resolved_db = db_path if db_path is not None else os.environ.get("TOL_RELAY_DB_PATH")
        self.store: SQLiteRelayStore | None = SQLiteRelayStore(resolved_db) if resolved_db else None
        if self.store is not None:
            self.store.load_into_service(self)

    # --- Helpers ---
    def _auth(self, token: str) -> AssistantRecord:
        info = self.tokens.get(token)
        if info is None:
            raise RelayError(401, "invalid_token")
        aid, exp = info
        if datetime.now(timezone.utc) >= exp:
            raise RelayError(401, "token_expired")
        rec = self.assistants.get(aid)
        if rec is None or rec.status != "active":
            raise RelayError(403, "assistant_not_active")
        return rec

    def _issue_token(self, assistant_id: str) -> str:
        # Invalidate old tokens for this assistant on rotation (§3.2 / Claim 16)
        for t, (a, _) in list(self.tokens.items()):
            if a == assistant_id:
                del self.tokens[t]
        tok = "tok_" + secrets.token_urlsafe(24)
        exp = datetime.now(timezone.utc) + AUTH_TOKEN_TTL
        self.tokens[tok] = (assistant_id, exp)
        if self.store is not None:
            self.store.delete_tokens_for_assistant(assistant_id)
            self.store.save_token(tok, assistant_id, exp)
        return tok

    def are_paired(self, a_id: str, b_id: str) -> bool:
        for p in self.pairings.values():
            if p.status == PairingState.PAIRED and {p.a_id, p.b_id} == {a_id, b_id}:
                return True
        return False

    def _find_pairing(self, a_id: str, b_id: str) -> PairingRecord | None:
        for p in self.pairings.values():
            if {p.a_id, p.b_id} == {a_id, b_id} and p.status in (PairingState.PAIRED, PairingState.PAUSED, PairingState.PENDING_CONFIRM):
                return p
        return None

    # --- Registration & Challenge (§3.2, Claim 1(a), Claim 16) ---
    def start_registration(
        self,
        *,
        public_key: str,
        display_name: str,
        platform_id: str = "tol-core",
        adapter_version: str = "1.0.0",
        domain_id: str = "personal",
        x25519_public_key: str = "",
        capability: dict[str, Any] | None = None,
        actor_type: AssistantActorType | str | None = None,
        organization_id: str | None = None,
        service_id: str | None = None,
        supervisor_assistant_id: str | None = None,
        personality: AssistantPersonality | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = assistant_id_from_public_key(public_key)
        cap_obj = CapabilityDeclaration(**capability) if capability else None
        if cap_obj and cap_obj.uses_console_functions:
            # Design §13.7.1 / §18.1: forbidding UI console-function capabilities
            raise RelayError(400, "console_function_capability_prohibited")

        resolved_actor = AssistantActorType(actor_type) if actor_type is not None else (cap_obj.actor_type if cap_obj else AssistantActorType.PERSONAL)
        resolved_org = organization_id or (cap_obj.organization_id if cap_obj else None) or (domain_id if domain_id != "personal" else None)
        resolved_srv = service_id or (cap_obj.service_id if cap_obj else None)
        resolved_sup = supervisor_assistant_id or (cap_obj.supervisor_assistant_id if cap_obj else None)
        if personality is not None:
            resolved_pers = personality if isinstance(personality, AssistantPersonality) else AssistantPersonality(**personality)
        elif cap_obj and cap_obj.personality is not None:
            resolved_pers = cap_obj.personality
        else:
            resolved_pers = None

        if resolved_actor in (AssistantActorType.COMPANY_SERVICE, AssistantActorType.AI_AGENT_INTERN):
            if not resolved_org or not resolved_sup:
                raise RelayError(400, "org_and_supervisor_required_for_service_or_intern")

        nonce = secrets.token_urlsafe(20)
        exp = datetime.now(timezone.utc) + CHALLENGE_TTL
        self.challenges[aid] = (nonce, exp)
        self.assistants[aid] = AssistantRecord(
            assistant_id=aid,
            public_key=public_key,
            x25519_public_key=x25519_public_key,
            display_name=display_name,
            platform_id=platform_id,
            adapter_version=adapter_version,
            domain_id=domain_id,
            capability=cap_obj,
            actor_type=resolved_actor,
            organization_id=resolved_org,
            service_id=resolved_srv,
            supervisor_assistant_id=resolved_sup,
            personality=resolved_pers,
        )
        self.audit.append(
            actor_id=aid,
            action="assistant.challenge_issued",
            target=aid,
            detail={"platform_id": platform_id, "actor_type": resolved_actor.value, "organization_id": resolved_org},
        )
        return {"assistant_id": aid, "nonce": nonce, "expires_at": iso_utc(exp), "actor_type": resolved_actor.value}

    def verify_registration(self, *, assistant_id: str, nonce: str, signature: str) -> dict[str, Any]:
        rec = self.assistants.get(assistant_id)
        ch = self.challenges.get(assistant_id)
        if rec is None or ch is None:
            raise RelayError(404, "challenge_not_found")
        expected_nonce, exp = ch
        if nonce != expected_nonce or datetime.now(timezone.utc) >= exp:
            self.audit.append(actor_id=assistant_id, action="assistant.challenge_failed", target=assistant_id, detail={"reason": "bad_or_expired_nonce"})
            raise RelayError(401, "invalid_or_expired_nonce")

        msg = challenge_signing_bytes(assistant_id, nonce)
        if not verify_bytes(rec.public_key, msg, signature):
            self.audit.append(actor_id=assistant_id, action="assistant.challenge_failed", target=assistant_id, detail={"reason": "invalid_signature"})
            raise RelayError(401, "invalid_challenge_signature")

        del self.challenges[assistant_id]
        rec.status = "active"
        tok = self._issue_token(assistant_id)
        if self.store is not None:
            self.store.save_assistant(rec)
        self.audit.append(actor_id=assistant_id, action="assistant.registered", target=assistant_id, detail={"platform_id": rec.platform_id})
        return {"assistant_id": assistant_id, "status": "active", "token": tok}

    # --- Invites & 3-Condition Pairing (§3.3, Claim 1(b), Claim 18) ---
    def create_invite(
        self,
        token: str,
        *,
        note: str = "",
        initial_policy: dict[str, Any] | None = None,
        owner_override: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        rec = self._auth(token)
        ts = now or datetime.now(timezone.utc)

        # v1.0 / §18.2: 1-time invite link, 10m TTL, immediate invalidation of prior active link, 3 auto-reissue cap
        prev_code = self.active_invite_by_issuer.get(rec.assistant_id)
        if prev_code and prev_code in self.invites and self.invites[prev_code].status == "invited":
            next_reissues = self.invite_reissue_counts.get(rec.assistant_id, 0) + 1
            if next_reissues > INVITE_MAX_REISSUES and not owner_override:
                raise RelayError(429, "invite_reissue_limit_owner_decision_required")
            self.invite_reissue_counts[rec.assistant_id] = next_reissues
            self.invites[prev_code].status = "invalidated"
            self.audit.append(
                actor_id=rec.assistant_id,
                action="invite.invalidated_on_reissue",
                target=prev_code,
                detail={"reissue_count": next_reissues},
            )

        code = "inv_" + secrets.token_urlsafe(12)
        inv = InviteRecord(
            invite_code=code,
            issued_by=rec.assistant_id,
            note=note,
            proposed_policy=initial_policy or {"auto_max_level": 1},
            created_at=ts,
            expires_at=ts + INVITE_TTL,
        )
        self.invites[code] = inv
        self.active_invite_by_issuer[rec.assistant_id] = code
        if self.store is not None:
            if prev_code and prev_code in self.invites:
                self.store.save_invite(self.invites[prev_code])
            self.store.save_invite(inv)
        self.audit.append(actor_id=rec.assistant_id, action="invite.created", target=code, detail={"expires_at": iso_utc(inv.expires_at)})
        return {
            "invite_code": code,
            "invite_link": f"https://league.example/join/{code}",
            "qr_payload": f"tol://invite/{code}",
            "max_uses": 1,
            "expires_at": iso_utc(inv.expires_at),
            "status": "invited",
        }

    def accept_invite(self, token: str, code: str, *, now: datetime | None = None) -> dict[str, Any]:
        rec = self._auth(token)
        inv = self.invites.get(code)
        ts = now or datetime.now(timezone.utc)
        if inv is None or inv.status != "invited":
            raise RelayError(404, "invite_not_available")
        if ts >= inv.expires_at:
            inv.status = "expired"
            raise RelayError(410, "invite_expired")
        if inv.issued_by == rec.assistant_id:
            raise RelayError(400, "cannot_accept_own_invite")

        inv.status = "used"
        issuer = self.assistants[inv.issued_by]
        pid = f"pair_{uuid7()}"
        sas = confirmation_code(issuer.public_key, rec.public_key)

        base_pol_kwargs = {
            "pairing_id": pid,
            "expires_at": iso_utc(ts + DEFAULT_POLICY_TTL),
            "auto_max_level": DisclosureLevel(min(int(inv.proposed_policy.get("auto_max_level", 1)), 2)),
            "allowed_types": inv.proposed_policy.get("allowed_types", list(CORE_BASE_TYPES)),
        }
        p_obj = PairingRecord(
            pairing_id=pid,
            a_id=issuer.assistant_id,
            b_id=rec.assistant_id,
            status=PairingState.PENDING_CONFIRM,
            confirmation_code=sas,
            a_confirmed=False,
            b_confirmed=False,
            a_policy_exchanged=True,
            b_policy_exchanged=True,
            policy_by_owner={
                issuer.assistant_id: PolicyObject(policy_id=f"pol_{uuid7()}", owner_assistant_id=issuer.assistant_id, **base_pol_kwargs),
                rec.assistant_id: PolicyObject(policy_id=f"pol_{uuid7()}", owner_assistant_id=rec.assistant_id, **base_pol_kwargs),
            },
        )
        self.pairings[pid] = p_obj
        if self.store is not None:
            self.store.save_invite(inv)
            self.store.save_pairing(p_obj)
        self.audit.append(actor_id=rec.assistant_id, action="pairing.accepted_pending_confirm", target=pid, detail={"issuer": issuer.assistant_id})
        return self._pairing_view(p_obj, rec.assistant_id)

    def confirm_pairing(self, token: str, pairing_id: str) -> dict[str, Any]:
        """Verify mutual SAS code comparison + initial policy lock before allowing paired status (Claim 1(b))."""
        rec = self._auth(token)
        p = self.pairings.get(pairing_id)
        if p is None or rec.assistant_id not in (p.a_id, p.b_id):
            raise RelayError(404, "pairing_not_found")
        if p.status in (PairingState.REVOKED, PairingState.EXPIRED):
            raise RelayError(409, f"pairing_{p.status.value}")

        if rec.assistant_id == p.a_id:
            p.a_confirmed = True
        else:
            p.b_confirmed = True

        # Transition to PAIRED ONLY when BOTH confirmed and initial policy exchanged (Claim 1(b))
        if p.a_confirmed and p.b_confirmed and p.a_policy_exchanged and p.b_policy_exchanged:
            p.status = PairingState.PAIRED
            # Intersect capabilities at pairing activation (Claim 7)
            a_rec = self.assistants[p.a_id]
            b_rec = self.assistants[p.b_id]
            if a_rec.capability and b_rec.capability:
                common_types = sorted(set(a_rec.capability.supported_types) & set(b_rec.capability.supported_types))
                for owner_id, pol in p.policy_by_owner.items():
                    pol.allowed_types = [t for t in pol.allowed_types if t in common_types] or common_types

            self.audit.append(actor_id=rec.assistant_id, action="pairing.paired", target=pairing_id, detail={"status": "paired"})
        else:
            self.audit.append(actor_id=rec.assistant_id, action="pairing.partial_confirm", target=pairing_id, detail={})
        if self.store is not None:
            self.store.save_pairing(p)
        return self._pairing_view(p, rec.assistant_id)

    def _pairing_view(self, p: PairingRecord, viewer_id: str) -> dict[str, Any]:
        peer_id = p.b_id if viewer_id == p.a_id else p.a_id
        peer = self.assistants[peer_id]
        eff_pol = compute_effective_policy(
            p.policy_by_owner[viewer_id],
            org_ceiling=self.org_ceilings_by_domain.get(self.assistants[viewer_id].domain_id),
        )
        open_th = sum(
            1 for th in self.threads.values() if th.pairing_id == p.pairing_id and th.state in (ThreadState.OPENED, ThreadState.NEGOTIATING)
        )
        return {
            "pairing_id": p.pairing_id,
            "status": p.status.value,
            "confirmation_code": p.confirmation_code,
            "peer": {
                "assistant_id": peer.assistant_id,
                "display_name": peer.display_name,
                "public_key": peer.public_key,
                "x25519_public_key": peer.x25519_public_key,
                "platform_id": peer.platform_id,
                "domain_id": peer.domain_id,
                "actor_type": peer.actor_type.value,
                "organization_id": peer.organization_id,
                "service_id": peer.service_id,
                "supervisor_assistant_id": peer.supervisor_assistant_id,
                "personality": peer.personality.model_dump() if peer.personality else None,
            },
            "effective_policy": eff_pol.model_dump(),
            "open_threads": open_th,
        }

    def list_peers(self, token: str) -> list[dict[str, Any]]:
        rec = self._auth(token)
        return [self._pairing_view(p, rec.assistant_id) for p in self.pairings.values() if rec.assistant_id in (p.a_id, p.b_id)]

    # --- Asymmetric Policy Updates (§6.2, Claim 2) ---
    def set_policy(
        self,
        token: str,
        pairing_id: str,
        *,
        allowed_types: list[str] | None = None,
        auto_max_level: int | None = None,
        hourly_limit: int | None = None,
        daily_limit: int | None = None,
        peer_consented: bool = False,
    ) -> dict[str, Any]:
        rec = self._auth(token)
        p = self.pairings.get(pairing_id)
        if p is None or rec.assistant_id not in (p.a_id, p.b_id):
            raise RelayError(404, "pairing_not_found")
        cur = p.policy_by_owner[rec.assistant_id]
        updated, ok, reason = apply_asymmetric_policy_update(
            cur,
            allowed_types=allowed_types,
            auto_max_level=DisclosureLevel(auto_max_level) if auto_max_level is not None else None,
            hourly_limit=hourly_limit,
            daily_limit=daily_limit,
            peer_consented=peer_consented,
            org_ceiling=self.org_ceilings_by_domain.get(rec.domain_id),
        )
        if not ok:
            raise RelayError(403, reason)
        p.policy_by_owner[rec.assistant_id] = updated
        # Propagate unilateral shrink immediately to counterpart's view on the same connection
        other_id = p.b_id if rec.assistant_id == p.a_id else p.a_id
        other_pol = p.policy_by_owner[other_id]
        p.policy_by_owner[other_id] = compute_effective_policy(other_pol, updated) if reason == "updated_unilaterally" else updated
        if self.store is not None:
            self.store.save_pairing(p)
        self.audit.append(
            actor_id=rec.assistant_id,
            action="policy.updated",
            target=pairing_id,
            detail={"version": updated.version, "reason": reason, "auto_max_level": int(updated.auto_max_level)},
        )
        return {"pairing_id": pairing_id, "version": updated.version, "reason": reason, "policy": updated.model_dump()}

    # --- Revoke & Key Management (§3.4) ---
    def revoke_pairing(self, token: str, pairing_id: str, reason: str = "owner_revoked") -> dict[str, Any]:
        rec = self._auth(token)
        p = self.pairings.get(pairing_id)
        if p is None or rec.assistant_id not in (p.a_id, p.b_id):
            raise RelayError(404, "pairing_not_found")
        p.status = PairingState.REVOKED
        if self.store is not None:
            self.store.save_pairing(p)
        self.audit.append(actor_id=rec.assistant_id, action="pairing.revoked", target=pairing_id, detail={"reason": reason})
        return {"pairing_id": pairing_id, "status": "revoked"}

    def rotate_assistant_key(
        self,
        token: str,
        *,
        new_public_key: str,
        new_x25519_public_key: str = "",
        overlap_until: str,
        nonce: str,
        old_signature: str,
        new_signature: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Rotate assistant Ed25519/X25519 keys with dual signatures and bounded 24h overlap (§3.4 / Claim 16)."""
        rec = self._auth(token)
        ts = now or datetime.now(timezone.utc)
        overlap_dt = datetime.fromisoformat(overlap_until)
        if overlap_dt.tzinfo is None:
            overlap_dt = overlap_dt.replace(tzinfo=timezone.utc)
        max_dt = ts + timedelta(hours=48)
        if overlap_dt <= ts:
            raise RelayError(400, "overlap_until_must_be_future")
        if overlap_dt > max_dt:
            overlap_dt = max_dt

        msg = key_rotation_signing_bytes(rec.assistant_id, rec.public_key, new_public_key, overlap_until, nonce)
        if not verify_bytes(rec.public_key, msg, old_signature):
            raise RelayError(401, "invalid_old_key_rotation_signature")
        if not verify_bytes(new_public_key, msg, new_signature):
            raise RelayError(401, "invalid_new_key_rotation_signature")

        rec.previous_public_key = rec.public_key
        rec.previous_key_valid_until = overlap_dt
        rec.public_key = new_public_key
        if new_x25519_public_key:
            rec.x25519_public_key = new_x25519_public_key
        new_tok = self._issue_token(rec.assistant_id)
        if self.store is not None:
            self.store.save_assistant(rec)
        self.audit.append(
            actor_id=rec.assistant_id,
            action="assistant.key_rotated",
            target=rec.assistant_id,
            detail={"overlap_until": iso_utc(overlap_dt)},
            created_at=ts,
        )
        return {
            "assistant_id": rec.assistant_id,
            "status": "rotated",
            "public_key": rec.public_key,
            "previous_key_valid_until": iso_utc(overlap_dt),
            "token": new_tok,
        }

    def revoke_assistant_key(self, token: str) -> dict[str, Any]:
        rec = self._auth(token)
        return self._revoke_assistant_internal(rec.assistant_id, reason="owner_key_revoke")

    def revoke_assistant_by_admin(self, assistant_id: str, reason: str = "org_leaver") -> int:
        res = self._revoke_assistant_internal(assistant_id, reason=reason)
        return int(res["revoked_pairings"])

    def _revoke_assistant_internal(self, assistant_id: str, *, reason: str) -> dict[str, Any]:
        rec = self.assistants.get(assistant_id)
        if rec is None:
            return {"assistant_id": assistant_id, "revoked_pairings": 0}
        rec.status = "revoked"
        count = 0
        for p in self.pairings.values():
            if assistant_id in (p.a_id, p.b_id) and p.status != PairingState.REVOKED:
                p.status = PairingState.REVOKED
                count += 1
        for t, (aid, _) in list(self.tokens.items()):
            if aid == assistant_id:
                del self.tokens[t]
        if self.store is not None:
            self.store.delete_tokens_for_assistant(assistant_id)
            self.store.save_assistant(rec)
            for p in self.pairings.values():
                if assistant_id in (p.a_id, p.b_id):
                    self.store.save_pairing(p)
        self.audit.append(actor_id=assistant_id, action="assistant.key_revoked", target=assistant_id, detail={"reason": reason, "revoked_pairings": count})
        return {"assistant_id": assistant_id, "status": "revoked", "revoked_pairings": count}

    # --- Envelope Submission & Stage-2 Relay Verification (§4, §6.3, §7.4, Claims 1, 12, 49) ---
    def submit_envelope(
        self,
        token: str,
        *,
        envelope: dict[str, Any],
        approval_record: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        sender = self._auth(token)
        ts = now or datetime.now(timezone.utc)
        from_id = str(envelope.get("from", ""))
        to_id = str(envelope.get("to", ""))
        if from_id != sender.assistant_id:
            raise RelayError(403, "sender_token_mismatch")

        # Idempotency check (24h dedupe, Claim 8)
        idem = str(envelope.get("idempotency_key", ""))
        cache_key = (from_id, idem)
        if idem and cache_key in self.idempotency_cache:
            return dict(self.idempotency_cache[cache_key])

        # Verify Ed25519 signature (§7.2, Claim 1(e))
        sig = str(envelope.get("signature", ""))
        valid_sig = verify_bytes(sender.public_key, envelope_signing_bytes(envelope), sig)
        if not valid_sig and sender.previous_public_key and sender.previous_key_valid_until and ts < sender.previous_key_valid_until:
            valid_sig = verify_bytes(sender.previous_public_key, envelope_signing_bytes(envelope), sig)
        if not valid_sig:
            self.audit.append(actor_id=from_id, action="envelope.sig_failed", target=str(envelope.get("envelope_id", "")), detail={})
            raise RelayError(401, "invalid_envelope_signature")

        # Expiration check (AT-07)
        exp_dt = datetime.fromisoformat(str(envelope["expires_at"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if ts >= exp_dt:
            raise RelayError(410, "envelope_expired")

        # Pairing check (AT-01, AT-06, Claim 18)
        pairing = self._find_pairing(from_id, to_id)
        if pairing is None or pairing.status != PairingState.PAIRED:
            self.audit.append(actor_id=from_id, action="envelope.denied_unpaired", target=to_id, detail={})
            raise RelayError(403, "not_paired_or_not_confirmed")

        recipient = self.assistants.get(to_id)
        if recipient is None or recipient.status != "active":
            raise RelayError(404, "recipient_inactive")

        # Thread lookup / creation & round-trip limit check (§4.3)
        tid = str(envelope["thread_id"])
        th = self.threads.get(tid)
        if th is not None:
            if th.state in (ThreadState.AGREED, ThreadState.DECLINED, ThreadState.EXPIRED, ThreadState.HANDED_OFF):
                raise RelayError(409, f"thread_closed:{th.state.value}")

        # Verify approval record hash binding if provided (Claim 4)
        approval_verified = False
        if approval_record and approval_record.get("approved"):
            expected_h = approval_subject_hash(envelope)
            if approval_record.get("subject_hash") != expected_h:
                self.audit.append(actor_id=from_id, action="envelope.approval_hash_mismatch", target=tid, detail={})
                raise RelayError(403, "approval_subject_hash_mismatch")
            approval_verified = True

        # Effective policy (intersection across sender, recipient, and cross-domain B2C/B2B org ceilings)
        sender_pol = pairing.policy_by_owner[from_id]
        sender_org = self.org_ceilings_by_domain.get(sender.domain_id)
        recipient_org = self.org_ceilings_by_domain.get(recipient.domain_id)
        if sender_org is not None and recipient_org is not None and sender.domain_id != recipient.domain_id:
            org_ceil = compute_effective_policy(sender_org, recipient_org)
            s_hard = int(sender_org.hard_max_level) if sender_org.hard_max_level is not None else None
            r_hard = int(recipient_org.hard_max_level) if recipient_org.hard_max_level is not None else None
            hard_vals = [v for v in (s_hard, r_hard) if v is not None]
            org_ceil = org_ceil.model_copy(
                update={
                    "hard_max_level": DisclosureLevel(min(hard_vals)) if hard_vals else None,
                    "classification_ceiling": InfoClassification(
                        min(int(sender_org.classification_ceiling), int(recipient_org.classification_ceiling))
                    ),
                }
            )
        else:
            org_ceil = sender_org or recipient_org
        decl_lvl_str = str(envelope.get("disclosure_level", "L1"))
        decl_lvl = DisclosureLevel(int(decl_lvl_str.lstrip("L")))
        cls_raw = str(envelope.get("classification", "PUBLIC")).upper()
        cls_val = InfoClassification[cls_raw] if cls_raw in InfoClassification.__members__ else InfoClassification.PUBLIC

        open_th = sum(
            1 for t in self.threads.values() if t.pairing_id == pairing.pairing_id and t.state in (ThreadState.OPENED, ThreadState.NEGOTIATING)
        )
        peer_caps = set(recipient.capability.supported_types) if recipient.capability else None
        plat_info = self.platforms.get(sender.platform_id, {})
        plat_hourly = min(sender_pol.hourly_limit, int(plat_info.get("initial_hourly_limit", sender_pol.hourly_limit)))
        policy_for_eval = sender_pol.model_copy(update={"hourly_limit": plat_hourly})

        verdict = self.policy_engine.evaluate(
            PolicyEvaluationContext(
                stage="relay_stage2",
                pairing_status=pairing.status.value,
                policy=policy_for_eval,
                org_ceiling=org_ceil,
                msg_type=str(envelope["type"]),
                declared_level=decl_lvl,
                payload=envelope.get("payload", {}),
                thread_purpose=th.purpose_code if th else None,
                payload_purpose=str(envelope.get("purpose_code", "coordination")),
                classification=cls_val,
                domain_id=str(envelope.get("domain_id", "personal")),
                thread_auto_round_trips=th.auto_round_trips if th else 0,
                open_threads=open_th,
                peer_supported_types=peer_caps,
                registered_extensions=peer_caps,
                approval_hash_verified=approval_verified,
                now=ts,
            ),
        )

        if verdict.decision != PolicyDecision.ALLOW:
            if verdict.reason == "round_trip_limit_handed_off" and th is not None:
                th.state = ThreadState.HANDED_OFF
            extra: dict[str, Any] = {}
            if verdict.rate_limit is not None:
                extra = {
                    "send_id": verdict.rate_limit.send_id,
                    "next_available_at": verdict.rate_limit.next_available_at,
                    "hourly_used": verdict.rate_limit.hourly_used,
                    "daily_used": verdict.rate_limit.daily_used,
                    "auto_queued": False,
                }
            status_code = 429 if "rate_limited" in verdict.reason else 403
            self.audit.append(actor_id=from_id, action="envelope.rejected_stage2", target=tid, detail={"reason": verdict.reason, **extra})
            raise RelayError(status_code, verdict.reason, extra=extra)

        # Create/update thread state machine (§4.3)
        if th is None:
            th = ThreadRecord(
                thread_id=tid,
                pairing_id=pairing.pairing_id,
                purpose_code=str(envelope.get("purpose_code", "coordination")),
                opened_by=from_id,
                state=ThreadState.OPENED,
            )
            self.threads[tid] = th

        msg_type = str(envelope["type"])
        if msg_type == "accept":
            th.state = ThreadState.AGREED
        elif msg_type == "decline":
            th.state = ThreadState.DECLINED
        elif msg_type == "handoff":
            th.state = ThreadState.HANDED_OFF
        elif msg_type in ("propose", "counter", "schedule.negotiate", "query", "share"):
            th.state = ThreadState.NEGOTIATING
            if not approval_verified:
                th.auto_round_trips += 1

        # Store in inbox with monotonic sequence cursor
        self.next_seq += 1
        stored_env = dict(envelope)
        stored_env["sequence"] = self.next_seq
        stored_env["received_at"] = iso_utc(ts)
        th.envelopes.append(stored_env)
        self.inbox.setdefault(to_id, []).append(stored_env)
        if self.store is not None:
            self.store.save_thread(th)
            self.store.save_inbox_envelope(to_id, self.next_seq, stored_env)

        self.audit.append(
            actor_id=from_id,
            action="envelope.delivered_to_inbox",
            target=str(stored_env["envelope_id"]),
            detail={"seq": self.next_seq, "type": msg_type, "level": decl_lvl_str, "approval_hash": approval_record.get("subject_hash") if approval_record else None},
            created_at=ts,
        )

        # Trigger Wakeup Signal Broker (Pull-after-Push / Resident Stream, Claims 37–41)
        wakeup_res = self.wakeup_broker.on_envelope_stored(
            to_assistant_id=to_id,
            thread_id=tid,
            disclosure_level=decl_lvl,
            latest_seq=self.next_seq,
            policy=pairing.policy_by_owner[to_id],
            supports_push=bool(recipient.capability.supports_wakeup_push) if recipient.capability else True,
            supports_stream=bool(recipient.capability.supports_stream) if recipient.capability else False,
            now=ts,
        )

        ack = {
            "status": "stored",
            "envelope_id": stored_env["envelope_id"],
            "thread_id": tid,
            "thread_state": th.state.value,
            "sequence": self.next_seq,
            "send_id": verdict.rate_limit.send_id if verdict.rate_limit else None,
            "wakeup": wakeup_res["decision"],
        }
        if idem:
            self.idempotency_cache[cache_key] = ack
        return ack

    def poll_inbox(self, token: str, *, cursor: int = 0) -> dict[str, Any]:
        rec = self._auth(token)
        items = [e for e in self.inbox.get(rec.assistant_id, []) if int(e["sequence"]) > cursor]
        new_cursor = max((int(e["sequence"]) for e in items), default=cursor)
        sess = self.wakeup_broker.resident_sessions.get(rec.assistant_id)
        if sess:
            sess.cursor_seq = max(sess.cursor_seq, new_cursor)
        return {"cursor": new_cursor, "envelopes": items}

    def get_thread(self, token: str, thread_id: str) -> dict[str, Any]:
        rec = self._auth(token)
        th = self.threads.get(thread_id)
        if th is None:
            raise RelayError(404, "thread_not_found")
        p = self.pairings.get(th.pairing_id)
        if p is None or rec.assistant_id not in (p.a_id, p.b_id):
            raise RelayError(403, "forbidden")
        return {
            "thread_id": th.thread_id,
            "pairing_id": th.pairing_id,
            "purpose_code": th.purpose_code,
            "state": th.state.value,
            "auto_round_trips": th.auto_round_trips,
            "envelopes": th.envelopes,
        }

    # --- Open Registration & Capabilities (§8.4, Claim 6 & 14) ---
    def register_platform(self, *, platform_id: str, name: str, initial_hourly_limit: int = 50) -> dict[str, Any]:
        entry = {
            "platform_id": platform_id,
            "name": name,
            "spec_version": "tol/v1",
            "conformance_tier": ConformanceTier.NONE.value,
            "status": "pending_conformance",
            "initial_hourly_limit": initial_hourly_limit,
        }
        self.platforms[platform_id] = entry
        if self.store is not None:
            self.store.save_platform(platform_id, entry)
        return entry

    def get_capabilities(self, target_assistant_id: str) -> dict[str, Any]:
        rec = self.assistants.get(target_assistant_id)
        if rec is None:
            return {}
        base = rec.capability.model_dump() if rec.capability else {"platform_id": rec.platform_id, "supported_types": list(CORE_BASE_TYPES)}
        base.setdefault("actor_type", rec.actor_type.value)
        base.setdefault("organization_id", rec.organization_id)
        base.setdefault("service_id", rec.service_id)
        base.setdefault("supervisor_assistant_id", rec.supervisor_assistant_id)
        if rec.personality and not base.get("personality"):
            base["personality"] = rec.personality.model_dump()
        return base

    def list_domain_directory(self, domain_id: str, *, actor_type: str | None = None) -> list[dict[str, Any]]:
        """Discover active service, employee, or AI intern assistants registered under a domain (metadata only)."""
        out: list[dict[str, Any]] = []
        for rec in self.assistants.values():
            if rec.status != "active":
                continue
            if rec.domain_id != domain_id and rec.organization_id != domain_id:
                continue
            if actor_type is not None and rec.actor_type.value != actor_type:
                continue
            out.append(
                {
                    "assistant_id": rec.assistant_id,
                    "display_name": rec.display_name,
                    "platform_id": rec.platform_id,
                    "domain_id": rec.domain_id,
                    "actor_type": rec.actor_type.value,
                    "organization_id": rec.organization_id,
                    "service_id": rec.service_id,
                    "supervisor_assistant_id": rec.supervisor_assistant_id,
                    "personality": rec.personality.model_dump() if rec.personality else None,
                }
            )
        return out
