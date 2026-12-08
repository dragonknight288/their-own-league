"""Append-only Hash-Chained Audit & Operational Ledger Governance (`§17`, `§18`, Patent `§18`, Claims 42–48).

Implements:
- Tamper-evident SHA-256 hash-chained append-only audit log
- Single-authority relay clock ACK verification & 3-strike `시계 불신` marking (Claim 43)
- 72-hour delayed agent signing key recovery envelope with non-consent on silence (Claim 44)
- Premise verification, demotion/re-promotion (2x cap -> bilateral -> 영구 불가) & Judgment Summary co-signing (Claims 42 & 45)
- Unconfirmed notification queue with pre-written TransitionMarker & atomic escalation batch (Claim 46)
- Simultaneous-receipt boundary inclusion & k-th retention tracking (Claim 47)
- Repeated-send 180-day blocklist & 5-year audit archive (Claim 48)
- 8-item co-annotation limit + `S` / `ST` linked addendum chains + `sha256-v1` folding hash (§17 / §18.9–18.11)
- Idempotent 1-hour recovery scan manager with deadlock detection & `재개 보류` state (§18.4–18.6, §18.19)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from tol_core.crypto import canonical_json, sha256_hex, uuid7
from tol_core.models import iso_utc

CLOCK_DRIFT_TOLERANCE = timedelta(hours=24)
CLOCK_DISTRUST_THRESHOLD = 3
KEY_RECOVERY_DELAY = timedelta(hours=72)
REPROMOTION_CAP = 2
CO_ANNOTATION_CAP = 8
FOLDING_HASH_RECENT_WINDOW = 20
S_ST_SUMMARY_CAP = 3
CORRECTION_ORDER_CAP = 3
INVALID_CITATION_ORDER_CAP = 8
BLOCKLIST_MAX_ITEMS = 1000
BLOCKLIST_RETENTION = timedelta(days=180)
ARCHIVE_RETENTION = timedelta(days=5 * 365)


@dataclass
class AuditEntry:
    seq: int
    audit_id: str
    domain_id: str
    actor_id: str
    action: str
    target: str
    detail: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: str


class HashChainedAuditLedger:
    """Append-only domain-partitioned hash-chained audit ledger (§9, §12.8)."""

    def __init__(self, domain_id: str = "personal") -> None:
        self.domain_id = domain_id
        self.entries: list[AuditEntry] = []
        self._last_hash = "sha256:" + ("0" * 64)

    def append(
        self,
        *,
        actor_id: str,
        action: str,
        target: str,
        detail: dict[str, Any] | None = None,
        created_at: datetime | None = None,
    ) -> AuditEntry:
        seq = len(self.entries) + 1
        ts = iso_utc(created_at)
        aid = f"aud_{uuid7()}"
        payload = {
            "seq": seq,
            "audit_id": aid,
            "domain_id": self.domain_id,
            "actor_id": actor_id,
            "action": action,
            "target": target,
            "detail": detail or {},
            "prev_hash": self._last_hash,
            "created_at": ts,
        }
        h = sha256_hex(canonical_json(payload), prefix=True)
        entry = AuditEntry(
            seq=seq,
            audit_id=aid,
            domain_id=self.domain_id,
            actor_id=actor_id,
            action=action,
            target=target,
            detail=dict(detail or {}),
            prev_hash=self._last_hash,
            entry_hash=h,
            created_at=ts,
        )
        self.entries.append(entry)
        self._last_hash = h
        return entry

    def verify_integrity(self) -> tuple[bool, int | None]:
        prev = "sha256:" + ("0" * 64)
        for e in self.entries:
            payload = {
                "seq": e.seq,
                "audit_id": e.audit_id,
                "domain_id": e.domain_id,
                "actor_id": e.actor_id,
                "action": e.action,
                "target": e.target,
                "detail": e.detail,
                "prev_hash": prev,
                "created_at": e.created_at,
            }
            expected = sha256_hex(canonical_json(payload), prefix=True)
            if e.prev_hash != prev or e.entry_hash != expected:
                return False, e.seq
            prev = e.entry_hash
        return True, None

    def query_for_actor(self, actor_id: str) -> list[AuditEntry]:
        return [e for e in self.entries if e.actor_id == actor_id or e.target.endswith(actor_id)]


@dataclass
class JudgmentSummary:
    """Judgment summary embedded in subsequent records and signed alongside them (Claim 42)."""

    judgment_id: str
    judged_at: str
    reason_code: str
    body_sha256: str
    verified_at: str | None = None
    status: str = "미대조"  # 대조 완료 | 신뢰 불가 | 미대조


@dataclass
class RecoveryEnvelopeState:
    recovery_id: str
    assistant_id: str
    owner_id: str
    new_public_key: str
    initiated_at: datetime
    effective_at: datetime
    peer_notifications: dict[str, str] = field(default_factory=dict)  # peer_id -> "unconfirmed" | "acknowledged"
    completed: bool = False


@dataclass
class NotificationQueueItem:
    item_id: str
    pairing_id: str
    target_owner_id: str
    reason: str
    created_at: datetime
    status: str = "보류"  # 보류 | 에스컬레이션 | 확인됨
    escalated_at: datetime | None = None
    transition_marker_id: str | None = None


@dataclass
class AddendumRecord:
    record_id: str
    root_record_id: str
    chain_kind: str  # "DEFAULT" | "S" | "ST"
    chain_seq: int
    annotations: list[dict[str, Any]] = field(default_factory=list)
    folding_summary_count: int = 0
    folding_hash: str | None = None
    next_record_id: str | None = None
    linked_other_chain_ids: list[str] = field(default_factory=list)


class LedgerGovernanceEngine:
    """Coordinates Patent §18 & Design §§17–18 operational rules over the hash-chained ledger."""

    def __init__(self, ledger: HashChainedAuditLedger | None = None) -> None:
        self.ledger = ledger or HashChainedAuditLedger("governance")
        self.clock_anomaly_streaks: dict[str, int] = {}
        self.clock_distrusted_senders: set[str] = set()
        self.recoveries: dict[str, RecoveryEnvelopeState] = {}
        self.policy_premises: dict[str, dict[str, Any]] = {}
        self.judgment_summaries: dict[str, JudgmentSummary] = {}
        self.unconfirmed_queue: list[NotificationQueueItem] = []
        self.transition_markers: dict[str, dict[str, Any]] = {}
        self.blocklist: dict[str, dict[str, Any]] = {}
        self.archive: dict[str, dict[str, Any]] = {}
        self.addendum_records: dict[str, list[AddendumRecord]] = {}
        self.simultaneous_count: int = 0

    # --- Claim 43: Relay Ledger Single-Authority ACK Clock Check ---
    def check_policy_ack(
        self,
        *,
        ack_id: str,
        sender_id: str,
        policy_version: int,
        current_policy_version: int,
        ack_created_at: datetime,
        ledger_now: datetime | None = None,
    ) -> dict[str, Any]:
        now = ledger_now or datetime.now(timezone.utc)
        if policy_version < current_policy_version:
            self.ledger.append(
                actor_id=sender_id,
                action="policy.ack_historical",
                target=ack_id,
                detail={"ack_version": policy_version, "current_version": current_policy_version},
                created_at=now,
            )
            return {"status": "historical_fact", "version": policy_version}

        drift = abs(now - ack_created_at)
        if drift > CLOCK_DRIFT_TOLERANCE:
            streak = self.clock_anomaly_streaks.get(ack_id, 0) + 1
            self.clock_anomaly_streaks[ack_id] = streak
            tag = "시계 불신" if streak >= CLOCK_DISTRUST_THRESHOLD else "시각 이상"
            if streak >= CLOCK_DISTRUST_THRESHOLD:
                self.clock_distrusted_senders.add(sender_id)
            self.ledger.append(
                actor_id=sender_id,
                action="policy.ack_clock_anomaly",
                target=ack_id,
                detail={"tag": tag, "streak": streak, "drift_seconds": int(drift.total_seconds()), "reason_code": "CLOCK_DRIFT_EXCEEDED"},
                created_at=now,
            )
            return {"status": tag, "streak": streak, "notify_owner": streak >= CLOCK_DISTRUST_THRESHOLD, "reason_code": "CLOCK_DRIFT_EXCEEDED"}

        self.clock_anomaly_streaks.pop(ack_id, None)
        self.ledger.append(
            actor_id=sender_id,
            action="policy.ack_verified",
            target=ack_id,
            detail={"version": policy_version},
            created_at=now,
        )
        return {"status": "valid", "version": policy_version}

    # --- Claim 44: Lost Agent Signing Key Recovery (72h delay + pull non-consent on silence) ---
    def initiate_key_recovery(
        self,
        *,
        assistant_id: str,
        owner_id: str,
        new_public_key: str,
        paired_peers: list[str],
        now: datetime | None = None,
    ) -> RecoveryEnvelopeState:
        ts = now or datetime.now(timezone.utc)
        rid = f"rec_{uuid7()}"
        state = RecoveryEnvelopeState(
            recovery_id=rid,
            assistant_id=assistant_id,
            owner_id=owner_id,
            new_public_key=new_public_key,
            initiated_at=ts,
            effective_at=ts + KEY_RECOVERY_DELAY,
            peer_notifications={pid: "unconfirmed" for pid in paired_peers},
        )
        self.recoveries[rid] = state
        self.ledger.append(
            actor_id=owner_id,
            action="key.recovery_initiated",
            target=assistant_id,
            detail={"recovery_id": rid, "effective_at": iso_utc(state.effective_at), "peer_count": len(paired_peers)},
            created_at=ts,
        )
        return state

    def finalize_key_recovery(self, recovery_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        ts = now or datetime.now(timezone.utc)
        st = self.recoveries[recovery_id]
        if ts < st.effective_at:
            return {"completed": False, "reason": "delay_window_active", "effective_at": iso_utc(st.effective_at)}
        st.completed = True
        unconfirmed_peers = [pid for pid, s in st.peer_notifications.items() if s == "unconfirmed"]
        self.ledger.append(
            actor_id=st.owner_id,
            action="key.recovery_completed",
            target=st.assistant_id,
            detail={
                "recovery_id": recovery_id,
                "unconfirmed_peers_recorded_non_consent": unconfirmed_peers,
                "silence_treated_as_consent": False,
            },
            created_at=ts,
        )
        return {"completed": True, "unconfirmed_peers": unconfirmed_peers, "silence_treated_as_consent": False}

    # --- Claim 42: Judgment Summary Co-signing & One-time Verification ---
    def register_and_verify_judgment_summary(
        self,
        *,
        judgment_id: str,
        judged_at: str,
        reason_code: str,
        original_body: dict[str, Any],
        submitted_body_hash: str,
        now: datetime | None = None,
    ) -> JudgmentSummary:
        ts = iso_utc(now)
        expected_hash = sha256_hex(canonical_json(original_body), prefix=True)
        matched = expected_hash == submitted_body_hash
        summary = JudgmentSummary(
            judgment_id=judgment_id,
            judged_at=judged_at,
            reason_code=reason_code,
            body_sha256=submitted_body_hash,
            verified_at=ts if matched else None,
            status="대조 완료" if matched else "신뢰 불가",
        )
        self.judgment_summaries[judgment_id] = summary
        self.ledger.append(
            actor_id="relay_ledger",
            action="judgment.summary_cited",
            target=judgment_id,
            detail={"status": summary.status, "verified_at": summary.verified_at, "reason_code": reason_code},
        )
        return summary

    # --- Claim 45: Premise Invalidation, Demotion & Re-promotion Cap ---
    def register_policy_change_premise(self, change_id: str, *, premise_id: str, premise_valid: bool) -> dict[str, Any]:
        status = "확정" if premise_valid else "전제 불확실"
        derived_status = "확정" if premise_valid else "전제 미검증"
        rec = {
            "change_id": change_id,
            "premise_id": premise_id,
            "status": status,
            "derived_status": derived_status,
            "repromotion_count": 0,
            "permanently_blocked": False,
        }
        self.policy_premises[change_id] = rec
        self.ledger.append(
            actor_id="relay_ledger",
            action="policy.premise_checked",
            target=change_id,
            detail=rec,
        )
        return rec

    def attempt_repromotion(self, change_id: str, *, bilateral_consensus: bool = False) -> dict[str, Any]:
        rec = self.policy_premises[change_id]
        if rec["permanently_blocked"]:
            return {"allowed": False, "status": "영구 불가"}
        rec["repromotion_count"] += 1
        if rec["repromotion_count"] > REPROMOTION_CAP:
            if not bilateral_consensus:
                rec["permanently_blocked"] = True
                rec["status"] = "영구 불가"
                self.ledger.append(actor_id="relay_ledger", action="policy.permanently_blocked", target=change_id, detail=rec)
                return {"allowed": False, "status": "영구 불가"}
            # Bilateral consensus resets back under tracking
            rec["status"] = "전원 합의 재승격"
            self.ledger.append(actor_id="owners", action="policy.bilateral_repromoted", target=change_id, detail=rec)
            return {"allowed": True, "status": "전원 합의 재승격"}
        rec["status"] = "확정"
        rec["derived_status"] = "확정"
        self.ledger.append(actor_id="owner", action="policy.repromoted", target=change_id, detail=rec)
        return {"allowed": True, "status": "확정", "repromotion_count": rec["repromotion_count"]}

    # --- Claim 46: Unconfirmed Notification Queue + Atomic Transition Marker ---
    def enqueue_unconfirmed_notification(
        self, *, pairing_id: str, target_owner_id: str, reason: str, created_at: datetime | None = None
    ) -> NotificationQueueItem:
        item = NotificationQueueItem(
            item_id=f"ntf_{uuid7()}",
            pairing_id=pairing_id,
            target_owner_id=target_owner_id,
            reason=reason,
            created_at=created_at or datetime.now(timezone.utc),
        )
        self.unconfirmed_queue.append(item)
        return item

    def pop_oldest_unconfirmed(self) -> list[NotificationQueueItem]:
        return sorted((i for i in self.unconfirmed_queue if i.status == "보류"), key=lambda x: x.created_at)

    def write_transition_marker(self, item_id: str, *, now: datetime | None = None) -> str:
        marker_id = f"mrk_{uuid7()}"
        ts = now or datetime.now(timezone.utc)
        self.transition_markers[marker_id] = {"marker_id": marker_id, "item_id": item_id, "created_at": ts, "committed": False}
        self.ledger.append(
            actor_id="relay_queue",
            action="queue.transition_marker",
            target=item_id,
            detail={"marker_id": marker_id},
            created_at=ts,
        )
        return marker_id

    def atomic_escalate_notification(
        self, item_id: str, *, marker_id: str, now: datetime | None = None
    ) -> dict[str, Any]:
        marker = self.transition_markers.get(marker_id)
        if marker is None or marker["item_id"] != item_id:
            return {"accepted": False, "reason": "missing_or_invalid_transition_marker"}
        ts = now or datetime.now(timezone.utc)
        target = next((i for i in self.unconfirmed_queue if i.item_id == item_id), None)
        if target is None:
            return {"accepted": False, "reason": "item_not_found"}
        target.status = "에스컬레이션"
        target.escalated_at = ts
        target.transition_marker_id = marker_id
        marker["committed"] = True
        self.ledger.append(
            actor_id="relay_queue",
            action="queue.atomic_escalate",
            target=item_id,
            detail={"marker_id": marker_id, "status": "에스컬레이션"},
            created_at=ts,
        )
        return {"accepted": True, "item_id": item_id, "marker_id": marker_id, "status": "에스컬레이션"}

    def recover_uncommitted_markers(self) -> list[str]:
        recovered: list[str] = []
        for mid, m in self.transition_markers.items():
            if not m["committed"]:
                res = self.atomic_escalate_notification(m["item_id"], marker_id=mid)
                if res.get("accepted"):
                    recovered.append(mid)
        return recovered

    # --- Claim 47: Simultaneous Receipt Boundary Inclusion ---
    def record_simultaneous_filing(
        self, *, filing_id: str, filed_at: datetime, expiry_at: datetime, recount_k: int = 0
    ) -> dict[str, Any]:
        is_simultaneous = filed_at == expiry_at
        if not is_simultaneous and filed_at > expiry_at:
            tag = "제기 무효"
            included = False
        elif is_simultaneous:
            self.simultaneous_count += 1
            tag = f"동시 접수 — 산입 유지({recount_k}차)" if recount_k > 0 else "동시 접수 — 산입"
            included = True
        else:
            tag = "정상 산입"
            included = True
        notify_owner = is_simultaneous and self.simultaneous_count >= 3
        self.ledger.append(
            actor_id="relay_ledger",
            action="filing.boundary_check",
            target=filing_id,
            detail={"tag": tag, "included": included, "simultaneous_count": self.simultaneous_count, "notify_owner": notify_owner},
            created_at=filed_at,
        )
        return {"included": included, "tag": tag, "notify_owner": notify_owner}

    # --- Claim 48: Repeated Release Resend Blocklist (180d) & 5y Archive ---
    def archive_and_blocklist_resend(self, decision_id: str, resend_count_after_notice: int, *, now: datetime | None = None) -> dict[str, Any]:
        ts = now or datetime.now(timezone.utc)
        if resend_count_after_notice <= 2:
            return {"blocklisted": False, "pending_opened": True}
        if len(self.blocklist) >= BLOCKLIST_MAX_ITEMS:
            # Move oldest into 5-year archive with audit retrieval logging
            oldest_id = min(self.blocklist, key=lambda k: self.blocklist[k]["moved_at"])
            archived = self.blocklist.pop(oldest_id)
            archived["archived_at"] = iso_utc(ts)
            archived["archive_expires_at"] = iso_utc(ts + ARCHIVE_RETENTION)
            self.archive[oldest_id] = archived

        rec = {
            "decision_id": decision_id,
            "moved_at": iso_utc(ts),
            "retention_until": iso_utc(ts + BLOCKLIST_RETENTION),
            "seq": len(self.ledger.entries) + 1,
        }
        self.blocklist[decision_id] = rec
        self.ledger.append(
            actor_id="relay_queue",
            action="resend.blocklisted",
            target=decision_id,
            detail=rec,
            created_at=ts,
        )
        return {"blocklisted": True, "pending_opened": False, "record": rec}

    def query_archive_for_audit(self, decision_id: str, *, auditor_id: str) -> dict[str, Any] | None:
        self.ledger.append(
            actor_id=auditor_id,
            action="archive.audit_query",
            target=decision_id,
            detail={"purpose": "audit_only"},
        )
        return self.archive.get(decision_id)

    # --- Design §18.9–18.10: 8-item Cap + S/ST Linked Addendum Chain + sha256-v1 Folding Hash ---
    def append_co_annotation(
        self,
        root_record_id: str,
        annotation: dict[str, Any],
        *,
        chain_kind: str = "DEFAULT",
        impact_verified_by_peer: bool = False,
    ) -> AddendumRecord:
        chain = self.addendum_records.setdefault(root_record_id, [])
        if not chain:
            chain.append(AddendumRecord(record_id=root_record_id, root_record_id=root_record_id, chain_kind=chain_kind, chain_seq=0))

        cur = chain[-1]
        if len(cur.annotations) >= CO_ANNOTATION_CAP:
            # 9th item on root or spillover to linked single-line addendum
            if len(chain) == 1 and not impact_verified_by_peer and cur.chain_kind == "DEFAULT":
                # Open linked addendum record preserving immutability of root
                pass
            nxt_seq = cur.chain_seq + 1
            suffix = "" if chain_kind == "DEFAULT" else f"{chain_kind}{nxt_seq}"
            new_id = f"{root_record_id}+{suffix or nxt_seq}"
            nxt = AddendumRecord(record_id=new_id, root_record_id=root_record_id, chain_kind=chain_kind, chain_seq=nxt_seq)
            cur.next_record_id = new_id
            chain.append(nxt)
            cur = nxt

        cur.annotations.append(annotation)
        return cur

    @staticmethod
    def compute_folding_hash(ignored_request_ids: list[str]) -> dict[str, Any]:
        """Fold older ignored requests beyond recent 20 into `sha256-v1` digest (§18.10 N-D82/N-D84)."""
        sorted_ids = sorted(ignored_request_ids)
        joined = "\x1f".join(sorted_ids)
        digest = sha256_hex(joined, prefix=True)
        return {
            "hash_alg_id": "sha256-v1",
            "separator": "U+001F",
            "folded_count": len(sorted_ids),
            "first_id": sorted_ids[0] if sorted_ids else None,
            "last_id": sorted_ids[-1] if sorted_ids else None,
            "digest": digest,
        }


class RecoveryScanManager:
    """Idempotent 1-hour recovery scan manager with deadlock & stall detection (§18.4–§18.19)."""

    def __init__(self, ledger: HashChainedAuditLedger | None = None) -> None:
        self.ledger = ledger or HashChainedAuditLedger("recovery_scan")
        self.closed_scan_ids: set[str] = set()
        self.active_scan_id: str | None = None
        self.last_progress_at: datetime | None = None
        self.resume_hold_entries: int = 0
        self.last_scan_hour_anchor: datetime | None = None

    def run_scan_cycle(
        self,
        *,
        items: list[dict[str, Any]],
        now: datetime | None = None,
        scan_id: str | None = None,
    ) -> dict[str, Any]:
        ts = now or datetime.now(timezone.utc)
        # Idempotent 1-hour window check (§18.4 N-D9)
        if self.last_scan_hour_anchor and (ts - self.last_scan_hour_anchor) < timedelta(hours=1):
            return {"skipped": True, "reason": "within_1h_idempotent_window"}

        # Closed Scan ID Collision Prevention (§18.19 N-D59: up to 3 regenerations -> hold)
        sid = scan_id or f"scn_{uuid7()}"
        retries = 0
        while sid in self.closed_scan_ids:
            retries += 1
            if retries >= 3:
                self.ledger.append(actor_id="relay_scan", action="scan.creation_held", target=sid, detail={"retries": retries})
                return {"skipped": True, "reason": "scan_id_collision_limit_hold"}
            sid = f"scn_{uuid7()}"

        self.last_scan_hour_anchor = ts
        self.active_scan_id = sid

        if items and all(item.get("status") == "보류" for item in items):
            # Do not pollute active resume counters on all-held scans (§18.6 N-D20)
            self.resume_hold_entries += 1
            self.ledger.append(
                actor_id="relay_scan",
                action="scan.resume_hold",
                target=sid,
                detail={"status": "재개 보류", "hold_entries": self.resume_hold_entries},
                created_at=ts,
            )
            return {"scan_id": sid, "status": "재개 보류", "processed": 0}

        processed = 0
        for item in items:
            if item.get("status") != "보류":
                processed += 1

        self.last_progress_at = ts
        self.closed_scan_ids.add(sid)
        self.active_scan_id = None
        self.ledger.append(
            actor_id="relay_scan",
            action="scan.completed",
            target=sid,
            detail={"processed": processed, "non_reuse_marked": True},
            created_at=ts,
        )
        return {"scan_id": sid, "status": "completed", "processed": processed}

    def check_deadlock(self, *, process_alive: bool, now: datetime | None = None, timeout_minutes: int = 120) -> bool:
        """Detect stall even when process heartbeat reports alive (§18.4 N-D11)."""
        if not process_alive:
            return True
        if self.active_scan_id and self.last_progress_at:
            ts = now or datetime.now(timezone.utc)
            return (ts - self.last_progress_at) > timedelta(minutes=timeout_minutes)
        return False
