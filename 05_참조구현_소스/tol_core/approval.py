"""Out-of-Band Approval Card Service (`tol_core`).

Implements Design v1.0 & Patent Claim 4 / §11.2 R-2:
- Rejects approvals arriving over chat, voice, or agent channels (`approval_channel_forbidden`).
- Binds approval cryptographically to `approval_subject_hash(envelope)` so 1-byte
  post-approval modification is rejected (`envelope_tampered_after_approval`).
- Prohibits promoting `L3` items into always-allow policies (`l3_policy_promotion_forbidden`).
- Enforces 24-hour auto-expiration on unanswered cards.
- Enforces 2 distinct approvers for `AIOpsApprovalLevel.AIOPS_L3` (R4).
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, Field

from tol_core.client import AdapterError
from tol_core.crypto import approval_subject_hash, uuid7
from tol_core.models import AIOpsApprovalLevel, ApprovalRecord, iso_utc


class ApprovalCard(BaseModel):
    """Structured Out-of-Band UI approval card rendered to the assistant's human owner."""

    card_id: str
    envelope_id: str
    thread_id: str
    to_assistant_id: str
    msg_type: str
    disclosure_level: str
    purpose_code: str
    disclosed_fields: dict[str, Any] = Field(default_factory=dict)
    subject_hash: str
    reason: str
    created_at: str
    expires_at: str
    can_promote_to_policy: bool
    requires_second_approver: bool = False
    status: str = "pending"  # pending | approved | rejected | expired


class ApprovalCardManager:
    """Lifecycle manager for Out-of-Band approval cards and bound ApprovalRecords."""

    def __init__(self) -> None:
        self._cards: dict[str, ApprovalCard] = {}
        self._envelopes: dict[str, dict[str, Any]] = {}
        self._by_envelope_id: dict[str, str] = {}

    @staticmethod
    def _parse_iso(ts_str: str) -> datetime:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt

    def create_card(
        self,
        envelope_dict: dict[str, Any],
        reason: str,
        *,
        aiops_level: AIOpsApprovalLevel | None = None,
        ttl_hours: int = 24,
        now: datetime | None = None,
    ) -> ApprovalCard:
        ts = now or datetime.now(timezone.utc)
        level = str(envelope_dict.get("disclosure_level", "L1"))
        subj_hash = approval_subject_hash(envelope_dict)
        card = ApprovalCard(
            card_id=f"card_{uuid7()}",
            envelope_id=str(envelope_dict["envelope_id"]),
            thread_id=str(envelope_dict["thread_id"]),
            to_assistant_id=str(envelope_dict["to"]),
            msg_type=str(envelope_dict["type"]),
            disclosure_level=level,
            purpose_code=str(envelope_dict.get("purpose_code", "coordination")),
            disclosed_fields=deepcopy(dict(envelope_dict.get("payload", {}))),
            subject_hash=subj_hash,
            reason=reason,
            created_at=iso_utc(ts),
            expires_at=iso_utc(ts + timedelta(hours=ttl_hours)),
            can_promote_to_policy=(level != "L3"),
            requires_second_approver=(aiops_level == AIOpsApprovalLevel.AIOPS_L3),
            status="pending",
        )
        self._cards[card.card_id] = card
        self._envelopes[card.card_id] = envelope_dict
        self._by_envelope_id[card.envelope_id] = card.card_id
        return card

    def get_card(self, card_id: str) -> ApprovalCard | None:
        return self._cards.get(card_id)

    def get_card_by_envelope(self, envelope_id: str) -> ApprovalCard | None:
        cid = self._by_envelope_id.get(envelope_id)
        return self._cards.get(cid) if cid else None

    def get_envelope(self, card_id: str) -> dict[str, Any] | None:
        return self._envelopes.get(card_id)

    def list_pending_cards(self, now: datetime | None = None) -> list[ApprovalCard]:
        ts = now or datetime.now(timezone.utc)
        pending: list[ApprovalCard] = []
        for card in self._cards.values():
            if card.status == "pending":
                if ts >= self._parse_iso(card.expires_at):
                    card.status = "expired"
                else:
                    pending.append(card)
        return pending

    def approve_card(
        self,
        card_id: str,
        *,
        approver_id: str,
        channel: str = "oob_ui_card",
        second_approver_id: str | None = None,
        promote_to_policy: bool = False,
        envelope: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        if channel != "oob_ui_card":
            raise AdapterError(
                "approval_channel_forbidden",
                "Approvals must come from Out-of-Band UI card, never chat/voice/agent",
            )

        card = self._cards.get(card_id)
        if card is None:
            raise AdapterError("approval_not_found")
        if card.status == "rejected":
            raise AdapterError("approval_rejected")
        if card.status == "expired":
            raise AdapterError("card_expired")

        ts = now or datetime.now(timezone.utc)
        if ts >= self._parse_iso(card.expires_at):
            card.status = "expired"
            raise AdapterError("card_expired")

        if promote_to_policy and not card.can_promote_to_policy:
            raise AdapterError(
                "l3_policy_promotion_forbidden",
                "L3 sensitive fields cannot be promoted to always-allow auto-send policies (§11.2 R-2)",
            )

        held_env = envelope if envelope is not None else self._envelopes.get(card_id)
        if held_env is None or approval_subject_hash(held_env) != card.subject_hash:
            raise AdapterError("envelope_tampered_after_approval")

        if card.requires_second_approver:
            if not second_approver_id or not second_approver_id.strip() or second_approver_id == approver_id:
                raise AdapterError(
                    "aiops_l3_two_person_approval_required",
                    "AIOps-L3 (R4) actions require two distinct human approvers",
                )

        card.status = "approved"
        return ApprovalRecord(
            approval_id=f"apr_{uuid7()}",
            owner_assistant_id=str(held_env.get("from", "")),
            subject_hash=card.subject_hash,
            envelope_id=card.envelope_id,
            approved=True,
            approved_at=iso_utc(ts),
            expires_at=card.expires_at,
            approver_id=approver_id,
            second_approver_id=second_approver_id,
        )

    def reject_card(self, card_id: str, *, approver_id: str) -> ApprovalCard:
        card = self._cards.get(card_id)
        if card is None:
            raise AdapterError("approval_not_found")
        card.status = "rejected"
        return card
