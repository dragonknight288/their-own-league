"""Topic Room (2-Layer Mesh over Pairings) with Entry-Locked Ceilings & Epoch Hybrid Encryption (`§16`, Claim 51)."""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from tol_core.crypto import (
    TopicRoomCrypto,
    canonical_json,
    generate_x25519_keypair,
    open_dual_whisper_joint,
    seal_dual_whisper_sender,
    sha256_hex,
    uuid7,
)
from tol_core.models import DisclosureLevel, TopicRoomState, iso_utc
from tol_relay.ledger_ops import HashChainedAuditLedger

EPOCH_MAX_AGE = timedelta(days=30)
EPOCH_MAX_ENVELOPES = 1000
PREEMPTIVE_REKEY_RATIO = 0.8
ROOM_DATA_MIN_PER_HOUR = 100
MEMBER_DATA_PER_HOUR = 20
ROOM_CONTROL_PER_HOUR = 100
WIDEN_CONSENT_WINDOW = timedelta(hours=72)
WIDEN_COOLDOWN = timedelta(hours=24)
SUCCESSION_WINDOWS = (timedelta(hours=72), timedelta(hours=48), timedelta(hours=24))
MAX_PINNED_MESSAGES = 3
MODERATOR_ACCEPT_WINDOW = timedelta(hours=24)


@dataclass
class RoomMember:
    assistant_id: str
    x25519_pub_b64: str
    entry_ceiling: DisclosureLevel
    entry_ceiling_version: int
    entry_policy_hash: str
    frozen_for_leave: bool = False


@dataclass
class TopicRoom:
    room_id: str
    purpose_code: str
    leader_id: str
    successor_chain: list[str]  # [1st, 2nd, 3rd] pre-designated
    genesis_hash: str
    state: TopicRoomState = TopicRoomState.IN_PROGRESS
    epoch: int = 1
    epoch_key: bytes = field(default_factory=TopicRoomCrypto.generate_epoch_key)
    epoch_created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    epoch_envelope_count: int = 0
    wrapped_epoch_keys: dict[str, dict[str, str]] = field(default_factory=dict)
    members: dict[str, RoomMember] = field(default_factory=dict)
    member_limit: int = 10
    last_widen_rejected_at: datetime | None = None
    messages: list[dict[str, Any]] = field(default_factory=list)
    data_timestamps: dict[str, deque[datetime]] = field(default_factory=dict)
    control_timestamps: deque[datetime] = field(default_factory=deque)
    head_hash: str = ""
    event_chain: list[dict[str, Any]] = field(default_factory=list)
    moderator_id: str | None = None
    moderator_nomination: dict[str, Any] | None = None
    pinned_messages: list[str] = field(default_factory=list)
    speaking_order: list[str] = field(default_factory=list)
    auto_consecutive_count: int = 0
    whispers: list[dict[str, Any]] = field(default_factory=list)
    whisper_reports: list[dict[str, Any]] = field(default_factory=list)
    relay_x25519_pub: str = ""
    relay_x25519_priv: str = ""
    leader_x25519_priv: str = ""


class TopicRoomManager:
    """Manages §16 Topic Rooms layered on top of verified 1:1 pairings."""

    def __init__(self, relay_service: Any, audit: HashChainedAuditLedger | None = None) -> None:
        self.relay = relay_service
        self.audit = audit or HashChainedAuditLedger("topic_room")
        self.rooms: dict[str, TopicRoom] = {}

    def _compute_genesis_hash(self, room_id: str, leader_id: str, purpose_code: str, successor_chain: list[str]) -> str:
        return sha256_hex(
            canonical_json(
                {
                    "room_id": room_id,
                    "purpose_code": "room",
                    "topic_purpose": purpose_code,
                    "leader_id": leader_id,
                    "successor_chain": successor_chain,
                }
            ),
            prefix=True,
        )

    def create_room(
        self,
        *,
        leader_id: str,
        leader_x25519_pub: str,
        topic_purpose: str,
        leader_ceiling: DisclosureLevel = DisclosureLevel.L1,
        successor_chain: list[str] | None = None,
        member_limit: int = 10,
    ) -> TopicRoom:
        rid = f"rm_{uuid7()}"
        succ = list(successor_chain or [])
        ghash = self._compute_genesis_hash(rid, leader_id, topic_purpose, succ)
        leader_pol_hash = sha256_hex(canonical_json({"member": leader_id, "ceiling": int(leader_ceiling), "v": 1}), prefix=True)
        leader = RoomMember(
            assistant_id=leader_id,
            x25519_pub_b64=leader_x25519_pub,
            entry_ceiling=leader_ceiling,
            entry_ceiling_version=1,
            entry_policy_hash=leader_pol_hash,
        )
        epoch_key = TopicRoomCrypto.generate_epoch_key()
        wrapped = TopicRoomCrypto.wrap_epoch_key(epoch_key, {leader_id: leader_x25519_pub}, 1)
        r_pub, r_priv = generate_x25519_keypair()
        room = TopicRoom(
            room_id=rid,
            purpose_code="room",  # §16.6 uniform metadata traffic code
            leader_id=leader_id,
            successor_chain=succ,
            genesis_hash=ghash,
            epoch=1,
            epoch_key=epoch_key,
            wrapped_epoch_keys=wrapped,
            members={leader_id: leader},
            member_limit=member_limit,
            moderator_id=leader_id,
            speaking_order=[leader_id],
            relay_x25519_pub=r_pub,
            relay_x25519_priv=r_priv,
        )
        self._append_room_chain(room, event_type="room.genesis", actor_id=leader_id, payload={"genesis_hash": ghash})
        self.rooms[rid] = room
        self.audit.append(actor_id=leader_id, action="room.genesis", target=rid, detail={"genesis_hash": ghash})
        return room

    def _append_room_chain(
        self,
        room: TopicRoom,
        *,
        event_type: str,
        actor_id: str,
        payload: dict[str, Any],
        expected_prev_head: str | None = None,
    ) -> dict[str, Any]:
        if expected_prev_head is not None and expected_prev_head != room.head_hash:
            return {
                "ok": False,
                "conflict": True,
                "expected_prev_head": expected_prev_head,
                "actual_head": room.head_hash,
            }
        seq = len(room.event_chain) + 1
        prev_hash = room.head_hash
        entry_hash = sha256_hex(
            canonical_json(
                {
                    "seq": seq,
                    "room_id": room.room_id,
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
        room.event_chain.append(link)
        room.head_hash = entry_hash
        return {"ok": True, "seq": seq, "head_hash": entry_hash}

    def verify_event_chain(self, room_id: str) -> dict[str, Any]:
        """Verify cryptographic hash linkage across all TopicRoom events."""
        room = self.rooms[room_id]
        prev = ""
        for idx, link in enumerate(room.event_chain, start=1):
            if link["seq"] != idx or link["prev_hash"] != prev:
                return {"valid": False, "broken_seq": idx, "reason": "prev_hash_mismatch"}
            recomputed = sha256_hex(
                canonical_json(
                    {
                        "seq": link["seq"],
                        "room_id": room.room_id,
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
        if prev != room.head_hash:
            return {"valid": False, "reason": "head_hash_mismatch"}
        return {"valid": True, "length": len(room.event_chain), "head_hash": room.head_hash}

    def verify_genesis_hash(self, room_id: str, claimed_hash: str) -> bool:
        return self.rooms[room_id].genesis_hash == claimed_hash

    def _rekey(self, room: TopicRoom, *, reason: str, now: datetime | None = None) -> int:
        ts = now or datetime.now(timezone.utc)
        room.epoch += 1
        room.epoch_key = TopicRoomCrypto.generate_epoch_key()
        room.epoch_created_at = ts
        room.epoch_envelope_count = 0
        pubs = {mid: m.x25519_pub_b64 for mid, m in room.members.items() if not m.frozen_for_leave}
        room.wrapped_epoch_keys = TopicRoomCrypto.wrap_epoch_key(room.epoch_key, pubs, room.epoch)
        self.audit.append(
            actor_id=room.leader_id,
            action="room.rekey",
            target=room.room_id,
            detail={"epoch": room.epoch, "reason": reason, "active_members": len(pubs)},
            created_at=ts,
        )
        return room.epoch

    def invite_and_join(
        self,
        room_id: str,
        *,
        candidate_id: str,
        candidate_x25519_pub: str,
        member_ceiling: DisclosureLevel = DisclosureLevel.L1,
        owner_approved: bool = True,
    ) -> dict[str, Any]:
        room = self.rooms[room_id]
        if room.state == TopicRoomState.FROZEN:
            return {"joined": False, "reason": "room_frozen"}
        if not owner_approved:
            return {"joined": False, "reason": "owner_approval_required"}
        if len(room.members) >= room.member_limit:
            return {"joined": False, "reason": "member_limit_reached"}
        # §16.1: 2-layer mesh constraint — candidate MUST already be paired with leader
        if not self.relay.are_paired(room.leader_id, candidate_id):
            return {"joined": False, "reason": "not_paired_with_leader"}

        pol_hash = sha256_hex(canonical_json({"member": candidate_id, "ceiling": int(member_ceiling), "v": 1}), prefix=True)
        room.members[candidate_id] = RoomMember(
            assistant_id=candidate_id,
            x25519_pub_b64=candidate_x25519_pub,
            entry_ceiling=member_ceiling,
            entry_ceiling_version=1,
            entry_policy_hash=pol_hash,
        )
        new_epoch = self._rekey(room, reason="member_joined")
        if candidate_id not in room.speaking_order:
            room.speaking_order.append(candidate_id)
        self._append_room_chain(
            room,
            event_type="room.member_joined",
            actor_id=candidate_id,
            payload={"epoch": new_epoch, "ceiling": int(member_ceiling)},
        )
        return {"joined": True, "epoch": new_epoch, "entry_policy_hash": pol_hash, "head_hash": room.head_hash}

    def update_member_ceiling(
        self,
        room_id: str,
        *,
        member_id: str,
        new_ceiling: DisclosureLevel,
        unanimous_consent: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """§16.3 Entry-locked per-member ceiling: down=immediate, up=unanimous consent + 24h cooldown."""
        ts = now or datetime.now(timezone.utc)
        room = self.rooms[room_id]
        m = room.members[member_id]
        if int(new_ceiling) >= 3:
            return {"updated": False, "reason": "l3_prohibited_in_room_ceiling"}

        if int(new_ceiling) > int(m.entry_ceiling):
            if room.last_widen_rejected_at and (ts - room.last_widen_rejected_at) < WIDEN_COOLDOWN:
                return {"updated": False, "reason": "widen_cooldown_active"}
            if not unanimous_consent:
                room.last_widen_rejected_at = ts
                return {"updated": False, "reason": "unanimous_consent_required_72h"}

        m.entry_ceiling = new_ceiling
        m.entry_ceiling_version += 1
        m.entry_policy_hash = sha256_hex(
            canonical_json({"member": member_id, "ceiling": int(new_ceiling), "v": m.entry_ceiling_version}),
            prefix=True,
        )
        new_epoch = self._rekey(room, reason="ceiling_changed", now=ts)
        return {"updated": True, "epoch": new_epoch, "policy_hash": m.entry_policy_hash}

    def two_phase_leave(self, room_id: str, *, member_id: str, now: datetime | None = None) -> dict[str, Any]:
        """§16.4: Phase 1 freeze leaving member -> rekey excluding them -> Phase 2 finalize removal."""
        ts = now or datetime.now(timezone.utc)
        room = self.rooms[room_id]
        if member_id not in room.members:
            return {"left": False, "reason": "not_a_member"}
        # Phase 1: freeze
        room.members[member_id].frozen_for_leave = True
        new_epoch = self._rekey(room, reason="member_leave_rekey", now=ts)
        # Phase 2: commit removal
        del room.members[member_id]
        if member_id in room.speaking_order:
            room.speaking_order.remove(member_id)
        self._append_room_chain(room, event_type="room.member_left", actor_id=member_id, payload={"epoch": new_epoch})
        self.audit.append(actor_id=member_id, action="room.left_two_phase", target=room_id, detail={"epoch": new_epoch}, created_at=ts)
        return {"left": True, "epoch": new_epoch, "head_hash": room.head_hash}

    def trigger_leader_succession(self, room_id: str, *, responses: dict[int, bool] | None = None, now: datetime | None = None) -> dict[str, Any]:
        """§16.5 Leader Succession: try 1st(72h) -> 2nd(48h) -> 3rd(24h); if none/empty, freeze room."""
        ts = now or datetime.now(timezone.utc)
        room = self.rooms[room_id]
        if not room.successor_chain:
            room.state = TopicRoomState.FROZEN
            self.audit.append(actor_id="relay_room", action="room.frozen_no_successor", target=room_id, detail={}, created_at=ts)
            return {"succeeded": False, "state": room.state.value, "reason": "no_pre_designated_successor"}

        resp = responses or {0: True}
        for rank_idx, cand_id in enumerate(room.successor_chain[:3]):
            if cand_id in room.members and resp.get(rank_idx, False):
                old = room.leader_id
                room.leader_id = cand_id
                new_epoch = self._rekey(room, reason="leader_succession", now=ts)
                self.audit.append(
                    actor_id=cand_id,
                    action="room.leader_succeeded",
                    target=room_id,
                    detail={"old_leader": old, "new_leader": cand_id, "rank": rank_idx + 1, "epoch": new_epoch},
                    created_at=ts,
                )
                return {"succeeded": True, "new_leader": cand_id, "rank": rank_idx + 1, "epoch": new_epoch}

        room.state = TopicRoomState.FROZEN
        self.audit.append(actor_id="relay_room", action="room.frozen_succession_exhausted", target=room_id, detail={}, created_at=ts)
        return {"succeeded": False, "state": room.state.value, "reason": "all_successors_unresponsive_7d"}

    def post_room_message(
        self,
        room_id: str,
        *,
        sender_id: str,
        payload: dict[str, Any],
        declared_level: DisclosureLevel,
        claimed_policy_hash: str,
        by_owner: bool = True,
        expected_prev_head: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Encrypt with current epoch key, pad to {256B,1KB,4KB,16KB} bucket, enforce policy hash, CAS & quotas."""
        ts = now or datetime.now(timezone.utc)
        room = self.rooms[room_id]
        if room.state == TopicRoomState.FROZEN:
            return {"accepted": False, "status_code": 403, "reason": "room_frozen"}
        m = room.members.get(sender_id)
        if m is None or m.frozen_for_leave:
            return {"accepted": False, "status_code": 403, "reason": "not_active_member"}

        # §16.6: Relay checks policy token hash without reading plaintext
        if claimed_policy_hash != m.entry_policy_hash:
            return {"accepted": False, "status_code": 403, "reason": "policy_denied"}
        if int(declared_level) > int(m.entry_ceiling):
            return {"accepted": False, "status_code": 403, "reason": "exceeds_entry_ceiling"}

        active_members = max(1, sum(1 for mm in room.members.values() if not mm.frozen_for_leave))
        auto_cap = min(6 * active_members, 30)
        if not by_owner and room.auto_consecutive_count >= auto_cap:
            return {
                "accepted": False,
                "status_code": 429,
                "reason": "consecutive_auto_send_limit_reached",
                "cap": auto_cap,
            }

        if expected_prev_head is not None and expected_prev_head != room.head_hash:
            return {
                "accepted": False,
                "status_code": 409,
                "reason": "cas_head_conflict",
                "head_hash": room.head_hash,
            }

        # §16.7 Data-plane rate limit: dynamic budget max(20, ceil(100/N)) and 100/h room floor
        dq = room.data_timestamps.setdefault(sender_id, deque())
        cutoff = ts - timedelta(hours=1)
        while dq and dq[0] <= cutoff:
            dq.popleft()
        dynamic_member_cap = max(MEMBER_DATA_PER_HOUR, math.ceil(ROOM_DATA_MIN_PER_HOUR / active_members))
        room_total_hour = sum(len(q) for q in room.data_timestamps.values())
        if len(dq) >= dynamic_member_cap and room_total_hour >= ROOM_DATA_MIN_PER_HOUR:
            return {"accepted": False, "status_code": 429, "reason": "room_data_rate_limited"}
        dq.append(ts)

        # Preemptive rekey check at 80% of 1,000 envelopes or 30d age (§16.4)
        age = ts - room.epoch_created_at
        if room.epoch_envelope_count >= int(EPOCH_MAX_ENVELOPES * PREEMPTIVE_REKEY_RATIO) or age >= timedelta(
            seconds=EPOCH_MAX_AGE.total_seconds() * PREEMPTIVE_REKEY_RATIO
        ):
            self._rekey(room, reason="preemptive_80pct_threshold", now=ts)

        sealed = TopicRoomCrypto.encrypt_room_payload(room.epoch_key, payload, room_id=room_id, epoch=room.epoch)
        room.epoch_envelope_count += 1
        room.auto_consecutive_count = 0 if by_owner else (room.auto_consecutive_count + 1)

        envelope_id = f"rmenv_{uuid7()}"
        chain = self._append_room_chain(
            room,
            event_type="room.message",
            actor_id=sender_id,
            payload={"envelope_id": envelope_id, "epoch": room.epoch, "by_owner": by_owner},
        )
        rec = {
            "envelope_id": envelope_id,
            "room_id": room_id,
            "sender_id": sender_id,
            "purpose_code": "room",
            "by_owner": by_owner,
            "sealed": sealed,
            "head_hash": chain["head_hash"],
            "created_at": iso_utc(ts),
        }
        room.messages.append(rec)
        return {
            "accepted": True,
            "envelope": rec,
            "padded_bucket_size": sealed["padded_bucket_size"],
            "epoch": room.epoch,
            "head_hash": chain["head_hash"],
            "dynamic_member_cap": dynamic_member_cap,
            "auto_consecutive_count": room.auto_consecutive_count,
        }

    def nominate_moderator(
        self,
        room_id: str,
        *,
        nominator_id: str,
        nominee_id: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Leader nominates an active member as room moderator (24h accept window)."""
        ts = now or datetime.now(timezone.utc)
        room = self.rooms[room_id]
        if nominator_id != room.leader_id:
            return {"nominated": False, "status_code": 403, "reason": "leader_only"}
        if nominee_id not in room.members or room.members[nominee_id].frozen_for_leave:
            return {"nominated": False, "status_code": 404, "reason": "nominee_not_active_member"}
        exp = ts + MODERATOR_ACCEPT_WINDOW
        room.moderator_nomination = {
            "nominee_id": nominee_id,
            "nominated_by": nominator_id,
            "nominated_at": ts,
            "expires_at": exp,
            "accepted": False,
        }
        self._append_room_chain(
            room,
            event_type="room.moderator_nominated",
            actor_id=nominator_id,
            payload={"nominee_id": nominee_id, "expires_at": iso_utc(exp)},
        )
        return {"nominated": True, "nominee_id": nominee_id, "expires_at": iso_utc(exp), "head_hash": room.head_hash}

    def accept_moderator(
        self,
        room_id: str,
        *,
        nominee_id: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Accept moderator nomination within 24h."""
        ts = now or datetime.now(timezone.utc)
        room = self.rooms[room_id]
        nom = room.moderator_nomination
        if nom is None or nom["nominee_id"] != nominee_id:
            return {"accepted": False, "status_code": 404, "reason": "no_matching_nomination"}
        if ts > nom["expires_at"]:
            return {"accepted": False, "status_code": 410, "reason": "nomination_expired_24h"}
        nom["accepted"] = True
        room.moderator_id = nominee_id
        self._append_room_chain(room, event_type="room.moderator_accepted", actor_id=nominee_id, payload={"moderator_id": nominee_id})
        return {"accepted": True, "moderator_id": nominee_id, "head_hash": room.head_hash}

    def pin_message(self, room_id: str, *, actor_id: str, envelope_id: str) -> dict[str, Any]:
        """Pin up to MAX_PINNED_MESSAGES (3) message IDs (leader/moderator only)."""
        room = self.rooms[room_id]
        if actor_id not in {room.leader_id, room.moderator_id}:
            return {"pinned": False, "status_code": 403, "reason": "moderator_or_leader_only"}
        if envelope_id in room.pinned_messages:
            return {"pinned": True, "pinned_messages": list(room.pinned_messages), "head_hash": room.head_hash}
        if len(room.pinned_messages) >= MAX_PINNED_MESSAGES:
            return {"pinned": False, "status_code": 409, "reason": "max_3_pins_reached"}
        room.pinned_messages.append(envelope_id)
        self._append_room_chain(room, event_type="room.message_pinned", actor_id=actor_id, payload={"envelope_id": envelope_id})
        return {"pinned": True, "pinned_messages": list(room.pinned_messages), "head_hash": room.head_hash}

    def set_speaking_order(self, room_id: str, *, actor_id: str, order: list[str]) -> dict[str, Any]:
        """Set explicit speaking order among active members (leader/moderator only)."""
        room = self.rooms[room_id]
        if actor_id not in {room.leader_id, room.moderator_id}:
            return {"updated": False, "status_code": 403, "reason": "moderator_or_leader_only"}
        valid_order = [mid for mid in order if mid in room.members and not room.members[mid].frozen_for_leave]
        room.speaking_order = valid_order
        self._append_room_chain(room, event_type="room.speaking_order", actor_id=actor_id, payload={"order": valid_order})
        return {"updated": True, "speaking_order": list(room.speaking_order), "head_hash": room.head_hash}

    def post_whisper(
        self,
        room_id: str,
        *,
        sender_id: str,
        recipient_id: str,
        body: str,
        leader_x25519_pub: str | None = None,
    ) -> dict[str, Any]:
        """Post dual-sealed whisper in Topic Room; room log omits sender_id (2-of-2 leader+relay key split)."""
        room = self.rooms[room_id]
        if room.state == TopicRoomState.FROZEN:
            return {"accepted": False, "status_code": 403, "reason": "room_frozen"}
        if sender_id not in room.members or recipient_id not in room.members:
            return {"accepted": False, "status_code": 403, "reason": "not_room_member"}
        sealed_id = f"whs_{uuid7()}"
        owner_pub = leader_x25519_pub or room.members[room.leader_id].x25519_pub_b64
        dual_sealed = seal_dual_whisper_sender(
            sender_id=sender_id,
            whisper_id=sealed_id,
            scope_id=room_id,
            owner_x25519_pub_b64=owner_pub,
            relay_x25519_pub_b64=room.relay_x25519_pub,
            context={"recipient_id": recipient_id},
        )
        room.whispers.append({"sealed_id": sealed_id, "recipient_id": recipient_id, "body": body, "dual_sealed": dual_sealed})
        chain = self._append_room_chain(
            room,
            event_type="room.whisper",
            actor_id="sealed",
            payload={"sealed_id": sealed_id, "recipient_id": recipient_id},
        )
        return {
            "accepted": True,
            "sealed_id": sealed_id,
            "recipient_sees_sender": sender_id,
            "room_log_entry": {"sealed_id": sealed_id, "head_hash": chain["head_hash"]},
        }

    def report_whisper(self, room_id: str, *, sealed_id: str, reporter_id: str, reason: str) -> dict[str, Any]:
        """Submit abuse report against a room whisper for joint leader+relay unsealing."""
        room = self.rooms[room_id]
        if not any(w["sealed_id"] == sealed_id for w in room.whispers):
            return {"reported": False, "status_code": 404, "reason": "whisper_not_found"}
        rep = {
            "report_id": f"wrep_{uuid7()}",
            "sealed_id": sealed_id,
            "reporter_id": reporter_id,
            "reason": reason,
            "status": "pending_joint_open",
            "created_at": iso_utc(),
        }
        room.whisper_reports.append(rep)
        self._append_room_chain(room, event_type="room.whisper_reported", actor_id=reporter_id, payload={"sealed_id": sealed_id})
        return {"reported": True, "report": rep, "head_hash": room.head_hash}

    def open_whisper_report(
        self,
        room_id: str,
        *,
        sealed_id: str,
        leader_approved: bool,
        relay_approved: bool,
        leader_x25519_priv: str,
        relay_x25519_priv: str | None = None,
    ) -> dict[str, Any]:
        """Unseal reported room whisper sender ONLY when both leader and relay approve and unseal their shares."""
        room = self.rooms[room_id]
        if not (leader_approved and relay_approved):
            return {"opened": False, "status_code": 403, "reason": "joint_leader_and_relay_approval_required"}
        match = next((w for w in room.whispers if w["sealed_id"] == sealed_id), None)
        if match is None:
            return {"opened": False, "status_code": 404, "reason": "whisper_not_found"}
        opened = open_dual_whisper_joint(
            sealed_whisper=match["dual_sealed"],
            owner_x25519_priv_b64=leader_x25519_priv,
            relay_x25519_priv_b64=relay_x25519_priv or room.relay_x25519_priv,
        )
        self._append_room_chain(room, event_type="room.whisper_joint_opened", actor_id="joint_leader_relay", payload={"sealed_id": sealed_id})
        return {"opened": True, "sealed_id": sealed_id, "sender_id": opened["sender_id"], "head_hash": room.head_hash}
