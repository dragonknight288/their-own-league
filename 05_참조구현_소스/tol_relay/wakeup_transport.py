"""Pull-after-Push Wakeup Signal Broker & Hybrid WebSocket/Polling Transport (`§5.3`, Patent `§15`, Claims 37–41)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from tol_core.crypto import canonical_json, sha256_hex, sign_bytes, uuid7
from tol_core.models import (
    DisclosureLevel,
    PolicyObject,
    WakeupSignal,
    iso_utc,
)
from tol_core.policy_engine import is_in_quiet_hours
from tol_relay.ledger_ops import HashChainedAuditLedger


@dataclass
class ResidentSession:
    assistant_id: str
    connected: bool = True
    last_heartbeat_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    cursor_seq: int = 0
    mode: str = "stream"  # stream | polling_fallback
    notifications_received: list[dict[str, Any]] = field(default_factory=list)


class WakeupSignalBroker:
    """Generates bodyless existence signals governed by per-pairing WakeupRules (Claims 37–41)."""

    def __init__(self, broker_priv_key_b64: str, audit: HashChainedAuditLedger | None = None) -> None:
        self._priv = broker_priv_key_b64
        self.audit = audit or HashChainedAuditLedger("wakeup")
        self.deferred_signals: dict[str, list[WakeupSignal]] = {}  # recipient_id -> queued signals during quiet hours
        self.dispatched_push_log: list[dict[str, Any]] = []
        self.resident_sessions: dict[str, ResidentSession] = {}

    def connect_resident(self, assistant_id: str, *, cursor_seq: int = 0, now: datetime | None = None) -> ResidentSession:
        sess = ResidentSession(
            assistant_id=assistant_id,
            connected=True,
            last_heartbeat_at=now or datetime.now(timezone.utc),
            cursor_seq=cursor_seq,
            mode="stream",
        )
        self.resident_sessions[assistant_id] = sess
        self.audit.append(actor_id=assistant_id, action="transport.stream_connected", target=assistant_id, detail={"cursor_seq": cursor_seq})
        return sess

    def disconnect_resident(self, assistant_id: str, *, reason: str = "heartbeat_timeout") -> ResidentSession | None:
        """Claim 40(c): On disconnect, seamlessly switch client to sequence-cursor polling fallback."""
        sess = self.resident_sessions.get(assistant_id)
        if sess is None:
            return None
        sess.connected = False
        sess.mode = "polling_fallback"
        self.audit.append(
            actor_id=assistant_id,
            action="transport.fallback_to_polling",
            target=assistant_id,
            detail={"reason": reason, "cursor_seq": sess.cursor_seq},
        )
        return sess

    def reconnect_resident(self, assistant_id: str, *, latest_relay_seq: int) -> dict[str, Any]:
        """Claim 40(d): Compare cursor with relay latest seq to pull any missed envelopes cleanly."""
        sess = self.resident_sessions[assistant_id]
        gap = max(0, latest_relay_seq - sess.cursor_seq)
        from_seq = sess.cursor_seq
        sess.connected = True
        sess.mode = "stream"
        self.audit.append(
            actor_id=assistant_id,
            action="transport.stream_reconnected",
            target=assistant_id,
            detail={"from_cursor": from_seq, "latest_relay_seq": latest_relay_seq, "gap_count": gap},
        )
        return {"reconnected": True, "pull_from_cursor": from_seq, "latest_seq": latest_relay_seq, "gap_count": gap}

    def on_envelope_stored(
        self,
        *,
        to_assistant_id: str,
        thread_id: str,
        disclosure_level: DisclosureLevel,
        latest_seq: int,
        policy: PolicyObject,
        supports_push: bool = True,
        supports_stream: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Emit arrival notice (resident stream) OR bodyless Pull-after-Push signal governed by WakeupRules."""
        ts = now or datetime.now(timezone.utc)
        rules = policy.wakeup_rules

        # Check quiet hours first (Claim 39)
        in_quiet = rules.quiet_hours_defer and is_in_quiet_hours(policy.quiet_hours, policy.timezone, ts)

        # Level gate: L3 (or above max_signal_level) suppresses push wakeup (Claim 39)
        if int(disclosure_level) > int(rules.max_signal_level):
            self.audit.append(
                actor_id="wakeup_broker",
                action="wakeup.suppressed_by_level",
                target=to_assistant_id,
                detail={"level": f"L{int(disclosure_level)}", "max_signal_level": f"L{int(rules.max_signal_level)}", "policy_version": policy.version},
                created_at=ts,
            )
            return {"decision": "suppressed", "reason": "level_exceeds_wakeup_max", "signal": None}

        # Redacted vs full existence signal (zero body, zero payload, zero ciphertext)
        redact = int(disclosure_level) > int(rules.redact_above_level)
        sig = WakeupSignal(
            signal_id=f"sig_{uuid7()}",
            to_assistant_id=to_assistant_id,
            existence=True,
            thread_id_hash=None if redact else sha256_hex(thread_id, prefix=True),
            disclosure_level=None if redact else f"L{int(disclosure_level)}",
            latest_seq=latest_seq,
            sender_anonymized=rules.anonymize_sender,
            policy_version=policy.version,
            issued_at=iso_utc(ts),
        )
        sig_payload = canonical_json(sig.model_dump(exclude={"broker_signature"}))
        sig.broker_signature = sign_bytes(self._priv, sig_payload)

        if in_quiet:
            self.deferred_signals.setdefault(to_assistant_id, []).append(sig)
            self.audit.append(
                actor_id="wakeup_broker",
                action="wakeup.deferred_quiet_hours",
                target=to_assistant_id,
                detail={"signal_id": sig.signal_id, "policy_version": policy.version},
                created_at=ts,
            )
            return {"decision": "deferred", "reason": "quiet_hours", "signal": None}

        # If resident session is connected via WebSocket/SSE stream, notify immediately
        sess = self.resident_sessions.get(to_assistant_id)
        if supports_stream and sess and sess.connected:
            sess.notifications_received.append(sig.model_dump())
            self.audit.append(
                actor_id="wakeup_broker",
                action="wakeup.stream_notified",
                target=to_assistant_id,
                detail={"signal_id": sig.signal_id, "redacted": redact, "policy_version": policy.version},
                created_at=ts,
            )
            return {"decision": "stream_sent", "redacted": redact, "signal": sig.model_dump()}

        if not supports_push:
            return {"decision": "poll_only", "signal": None}

        wire_sig = sig.model_dump()
        self.dispatched_push_log.append(wire_sig)
        self.audit.append(
            actor_id="wakeup_broker",
            action="wakeup.push_sent",
            target=to_assistant_id,
            detail={"signal_id": sig.signal_id, "redacted": redact, "policy_version": policy.version},
            created_at=ts,
        )
        return {"decision": "sent_minimal" if redact else "sent", "redacted": redact, "signal": wire_sig}

    def flush_deferred(self, assistant_id: str) -> list[dict[str, Any]]:
        queued = self.deferred_signals.pop(assistant_id, [])
        out = [s.model_dump() for s in queued]
        for item in out:
            self.dispatched_push_log.append(item)
        return out
