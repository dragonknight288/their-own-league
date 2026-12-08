"""Persona Agent ('Another Me'), Reality Stepwise Location Claims & 7-State Event Twin (`§14`, `§15`, Claims 26–36)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from tol_core.crypto import (
    build_salted_merkle_tree,
    canonical_json,
    generate_x25519_keypair,
    open_dual_whisper_joint,
    seal_dual_whisper_sender,
    sha256_hex,
    uuid7,
    verify_merkle_proof,
)
from tol_core.models import (
    PRECISION_TO_DISCLOSURE,
    DisclosureLevel,
    PersonaMode,
    PrecisionLevel,
    TwinState,
    iso_utc,
)

NEVER_DELEGATE_TOPICS = frozenset({"legal", "financial", "payment", "contract", "금전", "결제", "계약", "법적"})
SENSITIVE_PLACE_CLASSES = frozenset({"hospital", "medical", "religious", "peer_home"})


@dataclass
class PersonaProfileItem:
    item_id: str
    layer: str  # identity | trait | emotion | style | memory
    key: str
    value: Any
    confidence: float  # 0.0 .. 1.0
    owner_confirmed: bool = False
    expires_at: datetime | None = None  # Mandatory for emotion layer (§14.5, Claim 27)


@dataclass
class PersonaProfile:
    """Stored EXCLUSIVELY in owner's local storage; never uploaded to Relay or peers (Claim 26 & 27)."""

    owner_id: str
    version: int = 1
    items: dict[str, PersonaProfileItem] = field(default_factory=dict)
    device_salt: str = field(default_factory=lambda: secrets.token_hex(16))

    def version_hash(self) -> str:
        serial = {
            "owner_id": self.owner_id,
            "version": self.version,
            "items": [
                {
                    "id": i.item_id,
                    "layer": i.layer,
                    "key": i.key,
                    "confidence": i.confidence,
                    "confirmed": i.owner_confirmed,
                }
                for i in sorted(self.items.values(), key=lambda x: x.item_id)
            ],
        }
        return sha256_hex(canonical_json(serial), prefix=True)

    def merkle_tree(self) -> dict[str, Any]:
        """Build local salted Merkle tree excluding raw emotion items (Claim 27 & KR 10-3044468 design-around)."""
        exportable: dict[str, Any] = {
            i.key: {
                "item_id": i.item_id,
                "layer": i.layer,
                "value": i.value,
                "confidence": i.confidence,
                "owner_confirmed": i.owner_confirmed,
            }
            for i in sorted(self.items.values(), key=lambda x: x.key)
            if i.layer != "emotion"
        }
        return build_salted_merkle_tree(exportable, self.device_salt)

    def merkle_root(self) -> str:
        return self.merkle_tree()["root"]

    def generate_selective_proof(self, keys: list[str]) -> dict[str, Any]:
        """Generate selective disclosure Merkle proofs for only the requested attribute keys."""
        tree = self.merkle_tree()
        disclosed = {k: tree["leaves"][k] for k in keys if k in tree["leaves"]}
        return {"root": tree["root"], "disclosed": disclosed}

    @staticmethod
    def verify_selective_proof(root: str, disclosed: dict[str, dict[str, Any]]) -> bool:
        """Verify selective attribute disclosure proofs against a pinned profile_merkle_root."""
        if not disclosed:
            return False
        return all(
            verify_merkle_proof(k, entry["value"], entry["salt"], entry["proof"], root)
            for k, entry in disclosed.items()
        )


@dataclass
class DelegationCharter:
    charter_id: str
    pairing_id: str
    allowed_modes: list[PersonaMode] = field(default_factory=lambda: [PersonaMode.M1])
    allowed_topics: list[str] = field(default_factory=lambda: ["schedule_coordination", "dining"])
    min_confidence_threshold: float = 0.75
    allow_affect_signal: bool = False
    allow_trait_summary: bool = False
    version: int = 1
    expires_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(days=180))


class PersonaEngine:
    """On-device persona delegation evaluator with confidence gate & version hash notice (Claims 26–30)."""

    def __init__(self, profile: PersonaProfile) -> None:
        self.profile = profile
        self.delegation_history: list[dict[str, Any]] = []
        self.peer_observations_blocked: int = 0

    def upsert_item(self, item: PersonaProfileItem, *, owner_confirmed: bool) -> bool:
        """Only owner-confirmed updates enter the active profile (§14.2)."""
        if not owner_confirmed:
            return False
        item.owner_confirmed = True
        self.profile.items[item.item_id] = item
        self.profile.version += 1
        return True

    def active_items(self, now: datetime | None = None) -> list[PersonaProfileItem]:
        ts = now or datetime.now(timezone.utc)
        out: list[PersonaProfileItem] = []
        for it in self.profile.items.values():
            if it.expires_at is not None and ts >= it.expires_at:
                continue  # Expired emotion/transient items excluded from reasoning (Claim 27)
            if not it.owner_confirmed:
                continue
            out.append(it)
        return out

    def evaluate_delegation(
        self,
        *,
        charter: DelegationCharter,
        topic: str,
        requested_mode: PersonaMode,
        matter_importance: float,  # 0.0 (trivial) .. 1.0 (critical)
        proposal_text: str,
        affect_state_for_action: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Compute delegation confidence gate and build outbound envelope metadata without leaking profile/emotion."""
        ts = now or datetime.now(timezone.utc)
        # X-R1 / Claim 28: Financial, contract, legal matters NEVER delegated regardless of confidence
        if any(tok in topic.lower() for tok in NEVER_DELEGATE_TOPICS) or matter_importance >= 0.95:
            return {
                "delegated": False,
                "handoff_to_owner": True,
                "reason": "financial_or_legal_excluded",
            }

        if ts >= charter.expires_at or requested_mode not in charter.allowed_modes:
            return {
                "delegated": False,
                "handoff_to_owner": True,
                "reason": "mode_not_in_charter_or_expired",
            }

        if topic not in charter.allowed_topics and "*" not in charter.allowed_topics:
            return {
                "delegated": False,
                "handoff_to_owner": True,
                "reason": "topic_not_in_charter",
            }

        active = [it for it in self.active_items(ts) if it.layer != "emotion"]
        if not active:
            return {"delegated": False, "handoff_to_owner": True, "reason": "no_confirmed_profile_basis"}

        min_conf = min(it.confidence for it in active)
        delegation_confidence = max(0.0, min_conf * (1.0 - 0.35 * matter_importance))

        if delegation_confidence < charter.min_confidence_threshold:
            return {
                "delegated": False,
                "handoff_to_owner": True,
                "reason": "confidence_below_threshold",
                "delegation_confidence": round(delegation_confidence, 3),
                "threshold": charter.min_confidence_threshold,
            }

        v_hash = self.profile.version_hash()
        affect_signal: dict[str, Any] | None = None
        if charter.allow_affect_signal and affect_state_for_action:
            # Abstract behavior-level signal ONLY; never raw emotion text (Claim 27)
            affect_signal = {"availability": "low", "preferred_contact": "async", "source": "inferred"}

        envelope_meta = {
            "persona_notice": True,  # Mandatory per §14.4 / Claim 26
            "persona_mode": requested_mode.value,
            "profile_version": self.profile.version,
            "profile_version_hash": v_hash,
            "profile_merkle_root": self.profile.merkle_root(),
            "delegation_ref": {"charter_id": charter.charter_id, "version": charter.version},
            **({"affect_signal": affect_signal} if affect_signal else {}),
        }
        rec = {
            "delegation_id": f"dlg_{uuid7()}",
            "topic": topic,
            "mode": requested_mode.value,
            "confidence": round(delegation_confidence, 3),
            "basis_item_ids": [i.item_id for i in active],
            "profile_version_hash": v_hash,
            "created_at": iso_utc(ts),
        }
        self.delegation_history.append(rec)
        return {
            "delegated": True,
            "handoff_to_owner": False,
            "proposal_text": proposal_text,
            "delegation_confidence": round(delegation_confidence, 3),
            "envelope_meta": envelope_meta,
            "record": rec,
        }

    def attempt_peer_profiling(self) -> dict[str, Any]:
        """X-R4 (§14.9): Prohibit inferring/storing counterpart's emotional/personality profile."""
        self.peer_observations_blocked += 1
        return {"allowed": False, "reason": "counterpart_profiling_prohibited_XR4"}


@dataclass
class LocationClaim:
    claim_id: str
    assistant_id: str
    pairing_id: str
    precision_level: PrecisionLevel
    value: str
    purpose_code: str
    measured_at: str
    valid_until: str
    disclosure_level: DisclosureLevel
    revoked: bool = False


class RealityMeetupEngine:
    """Stepwise location claims & 5-step Meetup Session (§15.2–15.4, Claims 31–33)."""

    def __init__(self) -> None:
        self.claims: dict[str, LocationClaim] = {}
        self.pair_share_counts: dict[str, int] = {}
        self.meetups: dict[str, dict[str, Any]] = {}
        self.kill_switched_assistants: set[str] = set()

    def build_location_claim(
        self,
        *,
        assistant_id: str,
        pairing_id: str,
        raw_lat: float,
        raw_lng: float,
        requested_pl: PrecisionLevel,
        place_class: str = "other",
        is_sensitive_place: bool = False,
        purpose_code: str = "meeting_arrangement",
        meetup_session_id: str | None = None,
        owner_approved_pl4: bool = False,
        ttl_seconds: int = 3600,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Convert raw coordinates on-device into an irreversible cell claim (never ship raw coords unless approved PL-4 session)."""
        ts = now or datetime.now(timezone.utc)
        if assistant_id in self.kill_switched_assistants:
            return {"allowed": False, "reason": "location_kill_switch_active"}

        effective_pl = requested_pl
        # Claim 33: Sensitive place auto-downgrade
        if is_sensitive_place or place_class in SENSITIVE_PLACE_CLASSES:
            if int(effective_pl) > int(PrecisionLevel.PL_1):
                effective_pl = PrecisionLevel.PL_1

        if effective_pl == PrecisionLevel.PL_4:
            if not meetup_session_id or meetup_session_id not in self.meetups or self.meetups[meetup_session_id]["status"] != "open":
                return {"allowed": False, "reason": "pl4_requires_open_meetup_session"}
            if not owner_approved_pl4:
                return {"allowed": False, "reason": "pl4_requires_owner_approval"}

        count = self.pair_share_counts.get(pairing_id, 0) + 1
        self.pair_share_counts[pairing_id] = count

        # Anti-inference cell widening on repeated sharing (Claim 33)
        if effective_pl == PrecisionLevel.PL_1:
            value = "metro:Seoul"
        elif effective_pl == PrecisionLevel.PL_2:
            grid_deg = 0.02 if count < 3 else 0.05  # Widen grid cell if shared repeatedly
            cell_lat = round(raw_lat // grid_deg * grid_deg, 3)
            cell_lng = round(raw_lng // grid_deg * grid_deg, 3)
            value = f"cell:{cell_lat},{cell_lng}:w{grid_deg}"
        elif effective_pl == PrecisionLevel.PL_3:
            value = f"place:{place_class}"
        elif effective_pl == PrecisionLevel.PL_4:
            value = f"exact:{raw_lat:.6f},{raw_lng:.6f}"
        else:
            value = ""

        dlevel = PRECISION_TO_DISCLOSURE[effective_pl]
        claim = LocationClaim(
            claim_id=f"loc_{uuid7()}",
            assistant_id=assistant_id,
            pairing_id=pairing_id,
            precision_level=effective_pl,
            value=value,
            purpose_code=purpose_code,
            measured_at=iso_utc(ts),
            valid_until=iso_utc(ts + timedelta(seconds=ttl_seconds)),
            disclosure_level=dlevel,
        )
        self.claims[claim.claim_id] = claim
        return {"allowed": True, "claim": claim}

    def open_meetup_session(self, *, host_approved: bool, peer_approved: bool, scheduled_at: datetime, venue_p2: str) -> dict[str, Any]:
        """Stepwise disclosure (§15.4): session opens ONLY when both owners approve."""
        if not (host_approved and peer_approved):
            return {"opened": False, "reason": "both_owners_must_approve_meetup"}
        sid = f"mtp_{uuid7()}"
        self.meetups[sid] = {
            "session_id": sid,
            "status": "open",
            "venue_p2": venue_p2,
            "expires_at": iso_utc(scheduled_at + timedelta(hours=1)),
            "ephemeral_pl4_claims": [],
        }
        return {"opened": True, "session_id": sid, "expires_at": self.meetups[sid]["expires_at"]}

    def close_and_purge_meetup_session(self, session_id: str) -> dict[str, Any]:
        m = self.meetups[session_id]
        m["status"] = "closed"
        purged = 0
        for cid, cl in list(self.claims.items()):
            if cl.precision_level == PrecisionLevel.PL_4:
                del self.claims[cid]
                purged += 1
        return {"closed": True, "purged_pl4_claims": purged}

    def kill_switch(self, assistant_id: str) -> None:
        """§15.3 Emergency pause of all location sharing."""
        self.kill_switched_assistants.add(assistant_id)
        for cl in self.claims.values():
            if cl.assistant_id == assistant_id:
                cl.revoked = True


@dataclass
class EventTwinObject:
    """Canonical 7-state Event Twin (Claim 34, §15.5, §16.1)."""

    twin_id: str
    real_event_hash: str
    host_assistant_id: str
    moderator_id: str | None
    election_started_at: datetime | None = None
    state: TwinState = TwinState.DRAFT
    invited_peers: set[str] = field(default_factory=set)
    confirmed_attendees: set[str] = field(default_factory=set)
    termination_subscribers: set[str] = field(default_factory=set)
    interactions: list[dict[str, Any]] = field(default_factory=list)
    whispers: list[dict[str, Any]] = field(default_factory=list)
    mismatch_flagged: bool = False
    max_members: int = 300
    subrooms: list[str] = field(default_factory=list)
    audit_log: list[dict[str, Any]] = field(default_factory=list)
    head_hash: str = ""
    event_chain: list[dict[str, Any]] = field(default_factory=list)
    onsite_checkins: dict[str, dict[str, Any]] = field(default_factory=dict)
    floor_relays: list[dict[str, Any]] = field(default_factory=list)
    whisper_reports: list[dict[str, Any]] = field(default_factory=list)
    host_x25519_pub: str = ""
    host_x25519_priv: str = ""
    relay_x25519_pub: str = ""
    relay_x25519_priv: str = ""


class EventTwinEngine:
    """Manages Event Twin 7-state machine, bidirectional reality sync, 3-factor weights & frozen replay."""

    def __init__(self) -> None:
        self.twins: dict[str, EventTwinObject] = {}

    def _append_chain(
        self,
        twn: EventTwinObject,
        *,
        event_type: str,
        actor_id: str,
        payload: dict[str, Any],
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        if expected_prev_head is not None and expected_prev_head != twn.head_hash:
            return {
                "ok": False,
                "conflict": True,
                "expected_prev_head": expected_prev_head,
                "actual_head": twn.head_hash,
            }
        seq = len(twn.event_chain) + 1
        prev_hash = twn.head_hash
        entry_hash = sha256_hex(
            canonical_json(
                {
                    "seq": seq,
                    "twin_id": twn.twin_id,
                    "prev_hash": prev_hash,
                    "event_type": event_type,
                    "actor_id": actor_id,
                    "payload": payload,
                }
            ),
            prefix=True,
        )
        link = {
            "seq": seq,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "event_type": event_type,
            "actor_id": actor_id,
            "payload": payload,
            "created_at": iso_utc(),
        }
        twn.event_chain.append(link)
        twn.head_hash = entry_hash
        return {"ok": True, "seq": seq, "head_hash": entry_hash}

    def verify_event_chain(self, twin_id: str) -> dict[str, Any]:
        """Recompute and verify every hash link in the Event Twin cryptographic event_chain."""
        twn = self.twins[twin_id]
        prev = ""
        for idx, link in enumerate(twn.event_chain, start=1):
            if link["seq"] != idx or link["prev_hash"] != prev:
                return {"valid": False, "broken_seq": idx, "reason": "prev_hash_mismatch"}
            recomputed = sha256_hex(
                canonical_json(
                    {
                        "seq": link["seq"],
                        "twin_id": twn.twin_id,
                        "prev_hash": link["prev_hash"],
                        "event_type": link["event_type"],
                        "actor_id": link["actor_id"],
                        "payload": link["payload"],
                    }
                ),
                prefix=True,
            )
            if recomputed != link["entry_hash"]:
                return {"valid": False, "broken_seq": idx, "reason": "entry_hash_mismatch"}
            prev = recomputed
        if prev != twn.head_hash:
            return {"valid": False, "reason": "head_hash_mismatch"}
        return {"valid": True, "length": len(twn.event_chain), "head_hash": twn.head_hash}

    def create_twin(
        self,
        *,
        real_event_id: str,
        title_public: str,
        scheduled_at: str,
        place_general: str,
        host_assistant_id: str,
        paired_peers: list[str],
        host_x25519_pub: str | None = None,
        relay_x25519_pub: str | None = None,
    ) -> EventTwinObject:
        tid = f"twn_{uuid7()}"
        ev_hash = sha256_hex(
            canonical_json({"real_event_id": real_event_id, "title": title_public, "scheduled_at": scheduled_at, "place": place_general}),
            prefix=True,
        )
        h_pub, h_priv = generate_x25519_keypair()
        r_pub, r_priv = generate_x25519_keypair()
        twn = EventTwinObject(
            twin_id=tid,
            real_event_hash=ev_hash,
            host_assistant_id=host_assistant_id,
            moderator_id=host_assistant_id,
            state=TwinState.RECRUITING,
            invited_peers=set(paired_peers),
            confirmed_attendees={host_assistant_id},
            host_x25519_pub=host_x25519_pub or h_pub,
            host_x25519_priv="" if host_x25519_pub else h_priv,
            relay_x25519_pub=relay_x25519_pub or r_pub,
            relay_x25519_priv="" if relay_x25519_pub else r_priv,
        )
        self._append_chain(
            twn,
            event_type="twin.created",
            actor_id=host_assistant_id,
            payload={"real_event_hash": ev_hash, "state": TwinState.RECRUITING.value},
        )
        self.twins[tid] = twn
        return twn

    def join_attendee(
        self,
        twin_id: str,
        assistant_id: str,
        *,
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"joined": False, "reason": "twin_frozen_read_only"}
        if assistant_id not in twn.invited_peers and assistant_id != twn.host_assistant_id:
            return {"joined": False, "reason": "not_paired_with_host"}
        if expected_prev_head is not None and expected_prev_head != twn.head_hash:
            return {"joined": False, "status_code": 409, "reason": "cas_head_conflict", "head_hash": twn.head_hash}
        if len(twn.confirmed_attendees) >= twn.max_members:
            sub_id = f"{twin_id}_sub_{len(twn.subrooms) + 1}"
            twn.subrooms.append(sub_id)
            chain = self._append_chain(
                twn,
                event_type="twin.subroom_split",
                actor_id=assistant_id,
                payload={"subroom_id": sub_id},
            )
            return {"joined": True, "assigned_subroom": sub_id, "reason": "subroom_split_over_300", "head_hash": chain["head_hash"]}
        twn.confirmed_attendees.add(assistant_id)
        chain = self._append_chain(twn, event_type="twin.joined", actor_id=assistant_id, payload={"state": twn.state.value})
        return {"joined": True, "state": twn.state.value, "head_hash": chain["head_hash"]}

    def transition_state(
        self,
        twin_id: str,
        *,
        new_state: TwinState,
        actor_id: str,
        expected_prev_head: str | None = None,
        owner_confirmed: bool = True,
    ) -> dict[str, Any]:
        """CAS-protected 7-state transition for Event Twin (Divisional 3 Claim 7)."""
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"transitioned": False, "status_code": 403, "reason": "twin_frozen_read_only"}
        if not owner_confirmed:
            return {"transitioned": False, "status_code": 403, "reason": "owner_confirmation_required"}
        chain = self._append_chain(
            twn,
            event_type="twin.state_transition",
            actor_id=actor_id,
            payload={"from": twn.state.value, "to": new_state.value},
            expected_prev_head=expected_prev_head,
        )
        if chain.get("conflict"):
            return {"transitioned": False, "status_code": 409, "reason": "cas_head_conflict", "head_hash": twn.head_hash}
        twn.state = new_state
        if new_state == TwinState.COMPLETED:
            twn.termination_subscribers = set(twn.confirmed_attendees)
            twn.state = TwinState.FROZEN
        return {"transitioned": True, "state": twn.state.value, "head_hash": twn.head_hash}

    def request_onsite_checkin(self, twin_id: str, *, assistant_id: str) -> dict[str, Any]:
        """Mark peer check-in as onsite_pending; requires owner/host confirmation before onsite upgrade."""
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"accepted": False, "reason": "twin_frozen_read_only"}
        if assistant_id not in twn.confirmed_attendees:
            return {"accepted": False, "reason": "not_confirmed_attendee"}
        rec = {"status": "onsite_pending", "requested_at": iso_utc()}
        twn.onsite_checkins[assistant_id] = rec
        chain = self._append_chain(twn, event_type="twin.onsite_pending", actor_id=assistant_id, payload=rec)
        return {"accepted": True, "status": "onsite_pending", "head_hash": chain["head_hash"]}

    def confirm_onsite_checkin(
        self,
        twin_id: str,
        *,
        assistant_id: str,
        host_confirmed: bool = True,
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        """Confirm onsite presence so attendee receives in_person weight only after confirmation."""
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"confirmed": False, "reason": "twin_frozen_read_only"}
        if not host_confirmed:
            return {"confirmed": False, "reason": "host_confirmation_required"}
        existing = twn.onsite_checkins.get(assistant_id)
        if not existing or existing.get("status") != "onsite_pending":
            return {"confirmed": False, "reason": "no_pending_checkin"}
        chain = self._append_chain(
            twn,
            event_type="twin.onsite_confirmed",
            actor_id=twn.host_assistant_id,
            payload={"assistant_id": assistant_id},
            expected_prev_head=expected_prev_head,
        )
        if chain.get("conflict"):
            return {"confirmed": False, "status_code": 409, "reason": "cas_head_conflict", "head_hash": twn.head_hash}
        twn.onsite_checkins[assistant_id] = {"status": "onsite", "confirmed_at": iso_utc()}
        return {"confirmed": True, "status": "onsite", "head_hash": twn.head_hash}

    def relay_to_floor(
        self,
        twin_id: str,
        *,
        sender_id: str,
        content: str,
        declared_level: DisclosureLevel = DisclosureLevel.L1,
        owner_approved: bool = False,
    ) -> dict[str, Any]:
        """Relay an utterance to the live venue floor; L3 blocked and owner approval mandatory."""
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"relayed": False, "reason": "twin_frozen_read_only"}
        if declared_level == DisclosureLevel.L3:
            return {"relayed": False, "reason": "l3_blocked_on_floor_relay"}
        if not owner_approved:
            return {"relayed": False, "reason": "owner_approval_required"}
        rec = {
            "relay_id": f"flr_{uuid7()}",
            "sender_id": sender_id,
            "content": content,
            "disclosure_level": declared_level.value,
            "owner_approved": True,
            "created_at": iso_utc(),
        }
        twn.floor_relays.append(rec)
        chain = self._append_chain(twn, event_type="twin.floor_relay", actor_id=sender_id, payload={"relay_id": rec["relay_id"]})
        return {"relayed": True, "relay": rec, "head_hash": chain["head_hash"]}

    def post_interaction(
        self,
        twin_id: str,
        *,
        sender_id: str,
        content: str,
        attendance_mode: str = "twin_persona",
        role: str = "attendee",
        owner_approved: bool = True,
        weight_confirmed_at: datetime | None = None,
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        """Record interaction with Claim 34 frozen block, CAS check & 3-factor display weight (never censorship)."""
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"accepted": False, "reason": "twin_frozen_read_only"}
        if twn.mismatch_flagged:
            return {"accepted": False, "reason": "halted_pending_host_reality_resolution"}

        # 3-factor display weight (§15.5 / §16.1): presentation sorting only
        effective_mode = "in_person" if twn.onsite_checkins.get(sender_id, {}).get("status") == "onsite" else attendance_mode
        w_score = (2 if effective_mode == "in_person" else 1) + (2 if role == "host" else 0) + (1 if owner_approved else 0)
        entry = {
            "interaction_id": f"int_{uuid7()}",
            "sender_id": sender_id,
            "content": content,
            "persona_notice": effective_mode != "in_person",
            "display_weight": {
                "score": w_score,
                "factors": {
                    "attendance_mode": effective_mode,
                    "role": role,
                    "owner_approved": owner_approved,
                },
                "confirmed_at": iso_utc(weight_confirmed_at),
            },
            "created_at": iso_utc(),
        }
        chain = self._append_chain(
            twn,
            event_type="twin.interaction",
            actor_id=sender_id,
            payload={"interaction_id": entry["interaction_id"], "weight_score": w_score},
            expected_prev_head=expected_prev_head,
        )
        if chain.get("conflict"):
            return {"accepted": False, "status_code": 409, "reason": "cas_head_conflict", "head_hash": twn.head_hash}
        entry["head_hash"] = chain["head_hash"]
        twn.interactions.append(entry)
        return {"accepted": True, "entry": entry, "head_hash": chain["head_hash"]}

    def post_whisper(self, twin_id: str, *, sender_id: str, recipient_id: str, body: str) -> dict[str, Any]:
        """RT-R6: Show sender_id to recipient, log only 2-of-2 dual-sealed token in log; host+relay joint open on report."""
        twn = self.twins[twin_id]
        if twn.state == TwinState.FROZEN:
            return {"accepted": False, "reason": "twin_frozen_read_only"}
        sealed_id = f"whs_{uuid7()}"
        dual_sealed = seal_dual_whisper_sender(
            sender_id=sender_id,
            whisper_id=sealed_id,
            scope_id=twin_id,
            owner_x25519_pub_b64=twn.host_x25519_pub,
            relay_x25519_pub_b64=twn.relay_x25519_pub,
            context={"recipient_id": recipient_id},
        )
        twn.whispers.append(
            {
                "sealed_id": sealed_id,
                "recipient_id": recipient_id,
                "body": body,
                "dual_sealed": dual_sealed,
            }
        )
        chain = self._append_chain(
            twn,
            event_type="twin.whisper",
            actor_id="sealed",
            payload={"sealed_id": sealed_id, "recipient_id": recipient_id},
        )
        return {
            "accepted": True,
            "sealed_id": sealed_id,
            "recipient_sees_sender": sender_id,
            "room_log_entry": {"sealed_id": sealed_id, "head_hash": chain["head_hash"]},
        }

    def report_whisper(self, twin_id: str, *, sealed_id: str, reporter_id: str, reason: str) -> dict[str, Any]:
        """File an abuse report against a whisper; requires host+relay joint approval to unseal sender."""
        twn = self.twins[twin_id]
        if not any(w["sealed_id"] == sealed_id for w in twn.whispers):
            return {"reported": False, "reason": "whisper_not_found"}
        rep = {
            "report_id": f"wrep_{uuid7()}",
            "sealed_id": sealed_id,
            "reporter_id": reporter_id,
            "reason": reason,
            "status": "pending_joint_open",
            "created_at": iso_utc(),
        }
        twn.whisper_reports.append(rep)
        self._append_chain(twn, event_type="twin.whisper_reported", actor_id=reporter_id, payload={"sealed_id": sealed_id})
        return {"reported": True, "report": rep}

    def open_whisper_joint(
        self,
        twin_id: str,
        *,
        sealed_id: str,
        host_approved: bool,
        relay_approved: bool,
        host_x25519_priv: str | None = None,
        relay_x25519_priv: str | None = None,
    ) -> dict[str, Any]:
        """Unseal whisper sender ONLY under dual host + relay approval (X-R / RT-R6)."""
        twn = self.twins[twin_id]
        if not (host_approved and relay_approved):
            return {"opened": False, "status_code": 403, "reason": "joint_host_and_relay_approval_required"}
        match = next((w for w in twn.whispers if w["sealed_id"] == sealed_id), None)
        if match is None:
            return {"opened": False, "reason": "whisper_not_found"}
        h_priv = host_x25519_priv or twn.host_x25519_priv
        r_priv = relay_x25519_priv or twn.relay_x25519_priv
        opened = open_dual_whisper_joint(
            sealed_whisper=match["dual_sealed"],
            owner_x25519_priv_b64=h_priv,
            relay_x25519_priv_b64=r_priv,
        )
        twn.audit_log.append({"action": "twin.whisper_joint_opened", "sealed_id": sealed_id, "sender_id": opened["sender_id"]})
        self._append_chain(twn, event_type="twin.whisper_joint_opened", actor_id="joint_host_relay", payload={"sealed_id": sealed_id})
        return {"opened": True, "sealed_id": sealed_id, "sender_id": opened["sender_id"], "context": opened.get("context", {})}

    def sync_reality_feedback(
        self,
        twin_id: str,
        *,
        reported_real_state: TwinState,
        host_confirmed: bool = False,
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        """Bidirectional sync (Claim 34(d)-(e)): mismatch halts auto propagation until host confirms canonical state."""
        twn = self.twins[twin_id]
        if expected_prev_head is not None and expected_prev_head != twn.head_hash:
            return {"synchronized": False, "status_code": 409, "reason": "cas_head_conflict", "head_hash": twn.head_hash}
        if host_confirmed:
            twn.state = reported_real_state
            twn.mismatch_flagged = False
            if reported_real_state == TwinState.COMPLETED:
                twn.termination_subscribers = set(twn.confirmed_attendees)
                twn.state = TwinState.FROZEN  # Post-completion -> FROZEN (Claim 34(f), Design §15.5)
            chain = self._append_chain(
                twn,
                event_type="twin.reality_synced",
                actor_id=twn.host_assistant_id,
                payload={"state": twn.state.value},
            )
            return {"synchronized": True, "state": twn.state.value, "mismatch": False, "head_hash": chain["head_hash"]}

        if reported_real_state != twn.state:
            twn.mismatch_flagged = True
            twn.audit_log.append({"action": "reality_mismatch_handoff", "twin_state": twn.state.value, "reported": reported_real_state.value})
            self._append_chain(
                twn,
                event_type="twin.reality_mismatch",
                actor_id="reality_sync",
                payload={"reported": reported_real_state.value},
            )
            return {"synchronized": False, "mismatch": True, "handed_off_to_host": twn.host_assistant_id, "head_hash": twn.head_hash}
        return {"synchronized": True, "state": twn.state.value, "mismatch": False, "head_hash": twn.head_hash}

    def check_moderator_election_timeout(self, twin_id: str, *, verifier_id: str, now: datetime) -> dict[str, Any]:
        """Claim 34(f) & Design §15.5: 24h moderator election timeout -> FROZEN."""
        twn = self.twins[twin_id]
        if twn.moderator_id is None and twn.election_started_at is not None:
            if (now - twn.election_started_at) >= timedelta(hours=24):
                twn.state = TwinState.FROZEN
                twn.termination_subscribers = set(twn.confirmed_attendees)
                rec = {
                    "action": "moderator_election_timeout_frozen",
                    "election_started_at": iso_utc(twn.election_started_at),
                    "checked_at": iso_utc(now),
                    "verifier_id": verifier_id,
                }
                twn.audit_log.append(rec)
                self._append_chain(twn, event_type="twin.frozen_election_timeout", actor_id=verifier_id, payload=rec)
                return {"frozen": True, "record": rec, "head_hash": twn.head_hash}
        return {"frozen": False}

    def replay(self, twin_id: str, *, requester_id: str) -> dict[str, Any]:
        """Claim 34(f): Read-only replay permitted ONLY for termination-time subscribers."""
        twn = self.twins[twin_id]
        if twn.state != TwinState.FROZEN:
            return {"allowed": False, "reason": "not_frozen"}
        if requester_id not in twn.termination_subscribers:
            return {"allowed": False, "reason": "not_termination_subscriber"}
        return {"allowed": True, "read_only": True, "interactions": list(twn.interactions), "head_hash": twn.head_hash}
