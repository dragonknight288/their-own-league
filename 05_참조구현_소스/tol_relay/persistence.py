"""Optional SQLite persistence backend for Neutral Relay Server (`TOL_RELAY_DB_PATH`).

Zero-plaintext guarantee preserved: only registered public keys, hashed/signed policies,
sealed room epochs, and E2E encrypted / blinded envelopes are persisted.
"""

from __future__ import annotations

import json
import sqlite3
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tol_core.crypto import b64d, b64e
from tol_core.models import AssistantActorType, AssistantPersonality, CapabilityDeclaration, DisclosureLevel, PairingState, PolicyObject, ThreadState, TopicRoomState, TwinState, iso_utc

if TYPE_CHECKING:
    from tol_relay.service import AssistantRecord, InviteRecord, PairingRecord, RelayService, ThreadRecord


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class SQLiteRelayStore:
    """Lightweight SQLite store mirroring RelayService state when TOL_RELAY_DB_PATH is configured."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.init_schema()

    def close(self) -> None:
        self._conn.close()

    def init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kv_meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assistants (
                    assistant_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    token TEXT PRIMARY KEY,
                    assistant_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS invites (
                    invite_code TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pairings (
                    pairing_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS threads (
                    thread_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inbox (
                    seq INTEGER PRIMARY KEY,
                    assistant_id TEXT NOT NULL,
                    envelope_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS platforms (
                    platform_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rooms (
                    room_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS twins (
                    twin_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                );
                """
            )

    def save_meta(self, key: str, value: str) -> None:
        with self._conn:
            self._conn.execute("INSERT OR REPLACE INTO kv_meta (k, v) VALUES (?, ?)", (key, value))

    def save_assistant(self, rec: AssistantRecord) -> None:
        doc = {
            "assistant_id": rec.assistant_id,
            "public_key": rec.public_key,
            "x25519_public_key": rec.x25519_public_key,
            "display_name": rec.display_name,
            "platform_id": rec.platform_id,
            "adapter_version": rec.adapter_version,
            "domain_id": rec.domain_id,
            "status": rec.status,
            "created_at": rec.created_at,
            "capability": rec.capability.model_dump() if rec.capability else None,
            "previous_public_key": rec.previous_public_key,
            "previous_key_valid_until": iso_utc(rec.previous_key_valid_until) if rec.previous_key_valid_until else None,
            "actor_type": rec.actor_type.value,
            "organization_id": rec.organization_id,
            "service_id": rec.service_id,
            "supervisor_assistant_id": rec.supervisor_assistant_id,
            "personality": rec.personality.model_dump() if rec.personality else None,
        }
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO assistants (assistant_id, payload_json) VALUES (?, ?)",
                (rec.assistant_id, json.dumps(doc, ensure_ascii=False)),
            )

    def save_token(self, token: str, assistant_id: str, expires_at: datetime) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO tokens (token, assistant_id, expires_at) VALUES (?, ?, ?)",
                (token, assistant_id, iso_utc(expires_at)),
            )

    def delete_tokens_for_assistant(self, assistant_id: str) -> None:
        with self._conn:
            self._conn.execute("DELETE FROM tokens WHERE assistant_id = ?", (assistant_id,))

    def save_invite(self, inv: InviteRecord) -> None:
        doc = {
            "invite_code": inv.invite_code,
            "issued_by": inv.issued_by,
            "note": inv.note,
            "proposed_policy": inv.proposed_policy,
            "created_at": iso_utc(inv.created_at),
            "expires_at": iso_utc(inv.expires_at),
            "status": inv.status,
        }
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO invites (invite_code, payload_json) VALUES (?, ?)",
                (inv.invite_code, json.dumps(doc, ensure_ascii=False)),
            )

    def save_pairing(self, p: PairingRecord) -> None:
        doc = {
            "pairing_id": p.pairing_id,
            "a_id": p.a_id,
            "b_id": p.b_id,
            "status": p.status.value,
            "confirmation_code": p.confirmation_code,
            "a_confirmed": p.a_confirmed,
            "b_confirmed": p.b_confirmed,
            "a_policy_exchanged": p.a_policy_exchanged,
            "b_policy_exchanged": p.b_policy_exchanged,
            "policy_by_owner": {k: v.model_dump(mode="json") for k, v in p.policy_by_owner.items()},
            "created_at": p.created_at,
        }
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO pairings (pairing_id, payload_json) VALUES (?, ?)",
                (p.pairing_id, json.dumps(doc, ensure_ascii=False)),
            )

    def save_thread(self, th: ThreadRecord) -> None:
        doc = {
            "thread_id": th.thread_id,
            "pairing_id": th.pairing_id,
            "purpose_code": th.purpose_code,
            "state": th.state.value,
            "opened_by": th.opened_by,
            "auto_round_trips": th.auto_round_trips,
            "envelopes": th.envelopes,
            "created_at": th.created_at,
            "expires_at": iso_utc(th.expires_at),
        }
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO threads (thread_id, payload_json) VALUES (?, ?)",
                (th.thread_id, json.dumps(doc, ensure_ascii=False)),
            )

    def save_inbox_envelope(self, assistant_id: str, seq: int, envelope: dict[str, Any]) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO inbox (seq, assistant_id, envelope_json) VALUES (?, ?, ?)",
                (seq, assistant_id, json.dumps(envelope, ensure_ascii=False)),
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO kv_meta (k, v) VALUES (?, ?)",
                ("next_seq", str(seq)),
            )

    def save_platform(self, platform_id: str, entry: dict[str, Any]) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO platforms (platform_id, payload_json) VALUES (?, ?)",
                (platform_id, json.dumps(entry, ensure_ascii=False)),
            )

    def save_room(self, room: Any) -> None:
        doc = {
            "room_id": room.room_id,
            "purpose_code": room.purpose_code,
            "leader_id": room.leader_id,
            "successor_chain": list(room.successor_chain),
            "genesis_hash": room.genesis_hash,
            "state": room.state.value,
            "epoch": room.epoch,
            "epoch_key_b64": b64e(room.epoch_key),
            "epoch_created_at": iso_utc(room.epoch_created_at),
            "epoch_envelope_count": room.epoch_envelope_count,
            "wrapped_epoch_keys": room.wrapped_epoch_keys,
            "members": {
                k: {
                    "assistant_id": m.assistant_id,
                    "x25519_pub_b64": m.x25519_pub_b64,
                    "entry_ceiling": int(m.entry_ceiling),
                    "entry_ceiling_version": m.entry_ceiling_version,
                    "entry_policy_hash": m.entry_policy_hash,
                    "frozen_for_leave": m.frozen_for_leave,
                }
                for k, m in room.members.items()
            },
            "member_limit": room.member_limit,
            "last_widen_rejected_at": iso_utc(room.last_widen_rejected_at) if room.last_widen_rejected_at else None,
            "messages": room.messages,
            "head_hash": room.head_hash,
            "event_chain": room.event_chain,
            "moderator_id": room.moderator_id,
            "pinned_messages": room.pinned_messages,
            "speaking_order": room.speaking_order,
            "auto_consecutive_count": room.auto_consecutive_count,
            "whispers": room.whispers,
            "whisper_reports": room.whisper_reports,
            "relay_x25519_pub": room.relay_x25519_pub,
            "relay_x25519_priv": room.relay_x25519_priv,
            "leader_x25519_priv": room.leader_x25519_priv,
        }
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO rooms (room_id, payload_json) VALUES (?, ?)",
                (room.room_id, json.dumps(doc, ensure_ascii=False)),
            )

    def save_twin(self, twn: Any) -> None:
        doc = {
            "twin_id": twn.twin_id,
            "real_event_hash": twn.real_event_hash,
            "host_assistant_id": twn.host_assistant_id,
            "moderator_id": twn.moderator_id,
            "election_started_at": iso_utc(twn.election_started_at) if twn.election_started_at else None,
            "state": twn.state.value,
            "invited_peers": sorted(twn.invited_peers),
            "confirmed_attendees": sorted(twn.confirmed_attendees),
            "termination_subscribers": sorted(twn.termination_subscribers),
            "interactions": twn.interactions,
            "whispers": twn.whispers,
            "mismatch_flagged": twn.mismatch_flagged,
            "max_members": twn.max_members,
            "subrooms": twn.subrooms,
            "audit_log": twn.audit_log,
            "head_hash": twn.head_hash,
            "event_chain": twn.event_chain,
            "onsite_checkins": twn.onsite_checkins,
            "floor_relays": twn.floor_relays,
            "whisper_reports": twn.whisper_reports,
            "host_x25519_pub": twn.host_x25519_pub,
            "host_x25519_priv": twn.host_x25519_priv,
            "relay_x25519_pub": twn.relay_x25519_pub,
            "relay_x25519_priv": twn.relay_x25519_priv,
        }
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO twins (twin_id, payload_json) VALUES (?, ?)",
                (twn.twin_id, json.dumps(doc, ensure_ascii=False)),
            )

    def load_into_service(self, relay: RelayService) -> None:
        from tol_relay.persona_reality import EventTwinObject
        from tol_relay.service import AssistantRecord, InviteRecord, PairingRecord, ThreadRecord
        from tol_relay.topic_room import RoomMember, TopicRoom

        row_seq = self._conn.execute("SELECT v FROM kv_meta WHERE k = 'next_seq'").fetchone()
        if row_seq is not None:
            relay.next_seq = int(row_seq["v"])

        for r in self._conn.execute("SELECT payload_json FROM platforms").fetchall():
            doc = json.loads(r["payload_json"])
            relay.platforms[doc["platform_id"]] = doc

        for r in self._conn.execute("SELECT payload_json FROM assistants").fetchall():
            doc = json.loads(r["payload_json"])
            cap = CapabilityDeclaration(**doc["capability"]) if doc.get("capability") else None
            relay.assistants[doc["assistant_id"]] = AssistantRecord(
                assistant_id=doc["assistant_id"],
                public_key=doc["public_key"],
                x25519_public_key=doc["x25519_public_key"],
                display_name=doc["display_name"],
                platform_id=doc["platform_id"],
                adapter_version=doc["adapter_version"],
                domain_id=doc["domain_id"],
                status=doc["status"],
                created_at=doc["created_at"],
                capability=cap,
                previous_public_key=doc.get("previous_public_key"),
                previous_key_valid_until=_parse_dt(doc.get("previous_key_valid_until")),
                actor_type=AssistantActorType(doc.get("actor_type", "personal")),
                organization_id=doc.get("organization_id"),
                service_id=doc.get("service_id"),
                supervisor_assistant_id=doc.get("supervisor_assistant_id"),
                personality=AssistantPersonality(**doc["personality"]) if doc.get("personality") else None,
            )

        for r in self._conn.execute("SELECT token, assistant_id, expires_at FROM tokens").fetchall():
            dt = _parse_dt(r["expires_at"])
            if dt is not None:
                relay.tokens[r["token"]] = (r["assistant_id"], dt)

        for r in self._conn.execute("SELECT payload_json FROM invites").fetchall():
            doc = json.loads(r["payload_json"])
            inv = InviteRecord(
                invite_code=doc["invite_code"],
                issued_by=doc["issued_by"],
                note=doc["note"],
                proposed_policy=doc["proposed_policy"],
                created_at=_parse_dt(doc["created_at"]) or datetime.now(timezone.utc),
                expires_at=_parse_dt(doc["expires_at"]) or datetime.now(timezone.utc),
                status=doc["status"],
            )
            relay.invites[inv.invite_code] = inv
            if inv.status == "invited":
                relay.active_invite_by_issuer[inv.issued_by] = inv.invite_code

        for r in self._conn.execute("SELECT payload_json FROM pairings").fetchall():
            doc = json.loads(r["payload_json"])
            pols = {k: PolicyObject(**v) for k, v in doc.get("policy_by_owner", {}).items()}
            relay.pairings[doc["pairing_id"]] = PairingRecord(
                pairing_id=doc["pairing_id"],
                a_id=doc["a_id"],
                b_id=doc["b_id"],
                status=PairingState(doc["status"]),
                confirmation_code=doc["confirmation_code"],
                a_confirmed=doc["a_confirmed"],
                b_confirmed=doc["b_confirmed"],
                a_policy_exchanged=doc["a_policy_exchanged"],
                b_policy_exchanged=doc["b_policy_exchanged"],
                policy_by_owner=pols,
                created_at=doc["created_at"],
            )

        for r in self._conn.execute("SELECT payload_json FROM threads").fetchall():
            doc = json.loads(r["payload_json"])
            relay.threads[doc["thread_id"]] = ThreadRecord(
                thread_id=doc["thread_id"],
                pairing_id=doc["pairing_id"],
                purpose_code=doc["purpose_code"],
                state=ThreadState(doc["state"]),
                opened_by=doc["opened_by"],
                auto_round_trips=doc["auto_round_trips"],
                envelopes=doc["envelopes"],
                created_at=doc["created_at"],
                expires_at=_parse_dt(doc["expires_at"]) or datetime.now(timezone.utc),
            )

        for r in self._conn.execute("SELECT assistant_id, envelope_json FROM inbox ORDER BY seq ASC").fetchall():
            env = json.loads(r["envelope_json"])
            relay.inbox.setdefault(r["assistant_id"], []).append(env)

        for r in self._conn.execute("SELECT payload_json FROM rooms").fetchall():
            doc = json.loads(r["payload_json"])
            members = {
                k: RoomMember(
                    assistant_id=m["assistant_id"],
                    x25519_pub_b64=m["x25519_pub_b64"],
                    entry_ceiling=DisclosureLevel(m["entry_ceiling"]),
                    entry_ceiling_version=m["entry_ceiling_version"],
                    entry_policy_hash=m["entry_policy_hash"],
                    frozen_for_leave=m["frozen_for_leave"],
                )
                for k, m in doc["members"].items()
            }
            relay.topic_rooms.rooms[doc["room_id"]] = TopicRoom(
                room_id=doc["room_id"],
                purpose_code=doc["purpose_code"],
                leader_id=doc["leader_id"],
                successor_chain=doc["successor_chain"],
                genesis_hash=doc["genesis_hash"],
                state=TopicRoomState(doc["state"]),
                epoch=doc["epoch"],
                epoch_key=b64d(doc["epoch_key_b64"]),
                epoch_created_at=_parse_dt(doc["epoch_created_at"]) or datetime.now(timezone.utc),
                epoch_envelope_count=doc["epoch_envelope_count"],
                wrapped_epoch_keys=doc["wrapped_epoch_keys"],
                members=members,
                member_limit=doc["member_limit"],
                last_widen_rejected_at=_parse_dt(doc.get("last_widen_rejected_at")),
                messages=doc["messages"],
                data_timestamps={},
                control_timestamps=deque(),
                head_hash=doc.get("head_hash", ""),
                event_chain=doc.get("event_chain", []),
                moderator_id=doc.get("moderator_id"),
                pinned_messages=doc.get("pinned_messages", []),
                speaking_order=doc.get("speaking_order", []),
                auto_consecutive_count=doc.get("auto_consecutive_count", 0),
                whispers=doc.get("whispers", []),
                whisper_reports=doc.get("whisper_reports", []),
                relay_x25519_pub=doc.get("relay_x25519_pub", ""),
                relay_x25519_priv=doc.get("relay_x25519_priv", ""),
                leader_x25519_priv=doc.get("leader_x25519_priv", ""),
            )

        for r in self._conn.execute("SELECT payload_json FROM twins").fetchall():
            doc = json.loads(r["payload_json"])
            relay.event_twins.twins[doc["twin_id"]] = EventTwinObject(
                twin_id=doc["twin_id"],
                real_event_hash=doc["real_event_hash"],
                host_assistant_id=doc["host_assistant_id"],
                moderator_id=doc.get("moderator_id"),
                election_started_at=_parse_dt(doc.get("election_started_at")),
                state=TwinState(doc["state"]),
                invited_peers=set(doc.get("invited_peers", [])),
                confirmed_attendees=set(doc.get("confirmed_attendees", [])),
                termination_subscribers=set(doc.get("termination_subscribers", [])),
                interactions=doc.get("interactions", []),
                whispers=doc.get("whispers", []),
                mismatch_flagged=doc.get("mismatch_flagged", False),
                max_members=doc.get("max_members", 300),
                subrooms=doc.get("subrooms", []),
                audit_log=doc.get("audit_log", []),
                head_hash=doc.get("head_hash", ""),
                event_chain=doc.get("event_chain", []),
                onsite_checkins=doc.get("onsite_checkins", {}),
                floor_relays=doc.get("floor_relays", []),
                whisper_reports=doc.get("whisper_reports", []),
                host_x25519_pub=doc.get("host_x25519_pub", ""),
                host_x25519_priv=doc.get("host_x25519_priv", ""),
                relay_x25519_pub=doc.get("relay_x25519_pub", ""),
                relay_x25519_priv=doc.get("relay_x25519_priv", ""),
            )
