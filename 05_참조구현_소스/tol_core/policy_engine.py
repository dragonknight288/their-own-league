"""Deterministic Policy Engine (Stage 1 Adapter & Stage 2 Relay) for Their Own League (`§6`, `§7.4`, `§12.5`, `§1.6`).

Enforces:
- Dominant Premises P-17 (Owner approval gates sharing) & P-18 (Owner instruction overrides all)
- Field-level disclosure L0..L3 scoring and mismatch rejection (Claim 1(c), Claim 5)
- Structural ban on L3 auto-send (even if a policy attempts to set L3, Claim 1(d))
- Purpose binding across threads (Claim 3)
- Enterprise ceiling intersection `min(org_ceiling, personal_policy)` where employee approval
  cannot override org ceiling (Claim 19(c))
- Asymmetric policy updates: shrink = unilateral & immediate; expand = bilateral consent (Claim 2)
- Rolling 24h rate limiter (`100/h`, `500/d`): rejected attempts do NOT increment quota, returns
  `next_available_at` + `send_id`, and performs zero auto-queueing (§7.4, Claim 49).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from tol_core.crypto import uuid7
from tol_core.models import (
    PRECISION_TO_DISCLOSURE,
    DisclosureLevel,
    InfoClassification,
    PolicyDecision,
    PolicyObject,
    PrecisionLevel,
    TypeOverride,
)

DEFAULT_HOURLY_LIMIT = 100
DEFAULT_DAILY_LIMIT = 500
DEFAULT_MAX_ROUND_TRIPS = 6
DEFAULT_MAX_CONCURRENT_THREADS = 5
DEFAULT_POLICY_TTL = timedelta(days=180)

CORE_BASE_TYPES: tuple[str, ...] = (
    "ping",
    "pong",
    "propose",
    "counter",
    "accept",
    "decline",
    "query",
    "share",
    "schedule.negotiate",
    "handoff",
    "revoke-notice",
)

EXTENDED_TYPES: tuple[str, ...] = (
    "reality.presence",
    "reality.meetup.propose",
    "reality.meetup.accept",
    "reality.meetup.session-open",
    "reality.meetup.session-close",
    "reality.twin.create",
    "reality.twin.program-update",
    "reality.twin.interact",
    "reality.twin.freeze",
    "work.handover",
    "work.ops.alert",
    "work.ops.approve-request",
    "work.ops.action-status",
    "work.ops.handover",
    "work.ops.notice",
    "work.ops.postmortem-task",
    "room.genesis",
    "room.invite",
    "room.message",
    "room.rekey",
    "room.leave",
    "room.succession",
    "key.recovery",
    "policy.ack",
    "policy.repromote",
)

DEFAULT_CORE_TYPES = list(CORE_BASE_TYPES)

SENSITIVE_FIELD_HINTS: tuple[str, ...] = (
    "address",
    "exact_address",
    "exact_location",
    "phone",
    "phone_number",
    "mobile",
    "email",
    "contact",
    "health",
    "medical",
    "hospital",
    "diagnosis",
    "bank",
    "card",
    "account_number",
    "salary",
    "ssn",
    "title",
    "attendees",
    "주소",
    "상세주소",
    "연락처",
    "전화번호",
    "병원",
    "건강",
    "계좌",
    "급여",
    "주민번호",
)

# Field-level baseline disclosure specs for typed messages (§4.2, §6.1)
_FIELD_BASE_LEVELS: dict[str, dict[str, DisclosureLevel]] = {
    "ping": {"nonce": DisclosureLevel.L0, "connector_version": DisclosureLevel.L0},
    "pong": {"nonce": DisclosureLevel.L0, "connector_version": DisclosureLevel.L0},
    "propose": {
        "proposal_kind": DisclosureLevel.L1,
        "options": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
        "note": DisclosureLevel.L1,
    },
    "counter": {
        "options": DisclosureLevel.L1,
        "reason_code": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
        "note": DisclosureLevel.L1,
    },
    "accept": {
        "decision": DisclosureLevel.L1,
        "reason_code": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
        "note": DisclosureLevel.L1,
    },
    "decline": {
        "decision": DisclosureLevel.L1,
        "reason_code": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
        "note": DisclosureLevel.L1,
    },
    "query": {
        "requested_fields": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
    },
    "schedule.negotiate": {
        "free_slots": DisclosureLevel.L2,
        "busy_blocks": DisclosureLevel.L1,
        "timezone": DisclosureLevel.L1,
        "duration_min": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
        "note": DisclosureLevel.L1,
    },
    "handoff": {
        "reason": DisclosureLevel.L1,
        "summary": DisclosureLevel.L1,
        "urgency": DisclosureLevel.L0,
    },
    "revoke-notice": {
        "scope": DisclosureLevel.L0,
        "effective_at": DisclosureLevel.L0,
        "reason": DisclosureLevel.L0,
    },
    "work.handover": {
        "open_incidents": DisclosureLevel.L1,
        "meeting_schedule": DisclosureLevel.L2,
        "doc_refs": DisclosureLevel.L1,
        "purpose_code": DisclosureLevel.L0,
    },
    "work.ops.alert": {
        "incident_id": DisclosureLevel.L1,
        "severity": DisclosureLevel.L1,
        "entity": DisclosureLevel.L1,
        "evidence_refs": DisclosureLevel.L2,
        "confidence": DisclosureLevel.L1,
    },
    "work.ops.approve-request": {
        "incident_id": DisclosureLevel.L2,
        "action_kind": DisclosureLevel.L2,
        "target": DisclosureLevel.L2,
        "ttl_minutes": DisclosureLevel.L1,
        "evidence_refs": DisclosureLevel.L2,
    },
}


class PayloadValidationError(ValueError):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def _score_field_key(key: str, base: DisclosureLevel = DisclosureLevel.L1) -> DisclosureLevel:
    kl = key.lower()
    if any(hint in kl for hint in SENSITIVE_FIELD_HINTS):
        return DisclosureLevel.L3
    return base


def validate_and_score_payload(
    msg_type: str,
    payload: dict[str, Any],
    *,
    registered_extensions: set[str] | None = None,
) -> tuple[dict[str, DisclosureLevel], DisclosureLevel]:
    """Validate payload structure and compute per-field & max disclosure levels (§6.1, Claim 1(c), Claim 5).

    Raises `PayloadValidationError` if structural rules or precision correspondence fail.
    """
    if not isinstance(payload, dict):
        raise PayloadValidationError("bad_payload", "Payload must be a JSON object")

    is_known = msg_type in CORE_BASE_TYPES or msg_type in EXTENDED_TYPES
    if not is_known:
        if msg_type.startswith("x-") and "." in msg_type:
            if registered_extensions is not None and msg_type not in registered_extensions:
                raise PayloadValidationError("unsupported_extension_type", f"Unregistered extension {msg_type}")
        else:
            raise PayloadValidationError("unknown_type", f"Unknown message type: {msg_type}")

    field_levels: dict[str, DisclosureLevel] = {}

    if msg_type == "share":
        fields = payload.get("fields")
        declared = payload.get("field_levels", {})
        if not isinstance(fields, dict) or not fields:
            raise PayloadValidationError("bad_payload", "share payload requires non-empty 'fields' dict")
        if set(declared.keys()) != set(fields.keys()):
            raise PayloadValidationError("bad_payload", "Every shared field must declare its disclosure level")
        for k in fields:
            lvl_val = int(declared[k])
            if lvl_val < 0 or lvl_val > 3:
                raise PayloadValidationError("bad_payload", f"Invalid disclosure level {lvl_val} for {k}")
            lvl = _score_field_key(k, DisclosureLevel(lvl_val))
            field_levels[k] = lvl
        top = max(field_levels.values(), default=DisclosureLevel.L0)
        return field_levels, top

    # Reality types check precision_level -> disclosure_level correspondence (Patent Claim 31, 32)
    if msg_type.startswith("reality.presence") or msg_type.startswith("reality.meetup."):
        pl_raw = payload.get("precision_level", "PL-0")
        if isinstance(pl_raw, str) and pl_raw.startswith("PL-"):
            pl = PrecisionLevel(int(pl_raw.split("-")[1]))
        else:
            pl = PrecisionLevel(int(pl_raw))
        mapped_lvl = PRECISION_TO_DISCLOSURE[pl]
        if pl == PrecisionLevel.PL_4 and msg_type != "reality.meetup.session-open":
            raise PayloadValidationError(
                "pl4_outside_session",
                "PL-4 exact coordinates are strictly prohibited outside meetup.session-open (§15.2, §15.9)",
            )
        if pl == PrecisionLevel.PL_4 and not payload.get("meetup_session_id"):
            raise PayloadValidationError("missing_meetup_session", "PL-4 requires active meetup_session_id")
        field_levels["precision_level"] = mapped_lvl
        for k, v in payload.items():
            if k in ("precision_level", "meetup_session_id", "valid_until", "source_trust"):
                continue
            if k in ("exact_lat", "exact_lng", "exact_address"):
                field_levels[k] = DisclosureLevel.L3
            elif v not in (None, "", [], {}):
                field_levels[k] = _score_field_key(k, mapped_lvl)
        top = max(field_levels.values(), default=mapped_lvl)
        return field_levels, top

    # Persona original data guard (§14.2, Claim 27)
    if "persona_profile_raw" in payload or "emotion_raw" in payload:
        field_levels["persona_profile_raw"] = DisclosureLevel.L3
        return field_levels, DisclosureLevel.L3

    schema = _FIELD_BASE_LEVELS.get(msg_type, {})
    for k, v in payload.items():
        if v in (None, "", [], {}):
            continue
        base = schema.get(k, DisclosureLevel.L1)
        field_levels[k] = _score_field_key(k, base)

    top = max(field_levels.values(), default=DisclosureLevel.L0)
    return field_levels, top


def compute_effective_policy(
    personal: PolicyObject,
    org_ceiling: PolicyObject | None = None,
    bridge_policy: PolicyObject | None = None,
) -> PolicyObject:
    """Compute intersection policy where Most Restrictive Wins (§1.4 P-12, §12.5, Claim 19(b)).

    Neither employee approval nor personal preference may exceed org_ceiling or L3 auto-ban.
    """
    eff_allowed = list(personal.allowed_types)
    eff_auto = int(personal.clamped_auto_max())
    eff_class = int(personal.classification_ceiling)
    eff_hourly = personal.hourly_limit
    eff_daily = personal.daily_limit
    eff_rt = personal.max_auto_round_trips
    eff_open = personal.max_open_threads
    eff_quiet = list(personal.quiet_hours)

    layers = [layer for layer in (org_ceiling, bridge_policy) if layer is not None]
    for layer in layers:
        layer_types = set(layer.allowed_types)
        eff_allowed = [t for t in eff_allowed if t in layer_types]
        eff_auto = min(eff_auto, int(layer.clamped_auto_max()))
        eff_class = min(eff_class, int(layer.classification_ceiling))
        eff_hourly = min(eff_hourly, layer.hourly_limit)
        eff_daily = min(eff_daily, layer.daily_limit)
        eff_rt = min(eff_rt, layer.max_auto_round_trips)
        eff_open = min(eff_open, layer.max_open_threads)
        if layer.quiet_hours and not eff_quiet:
            eff_quiet = list(layer.quiet_hours)

    return personal.model_copy(
        update={
            "allowed_types": eff_allowed,
            "auto_max_level": DisclosureLevel(eff_auto),
            "classification_ceiling": InfoClassification(eff_class),
            "hourly_limit": eff_hourly,
            "daily_limit": eff_daily,
            "max_auto_round_trips": eff_rt,
            "max_open_threads": eff_open,
            "quiet_hours": eff_quiet,
        }
    )


def apply_asymmetric_policy_update(
    current: PolicyObject,
    *,
    allowed_types: list[str] | None = None,
    auto_max_level: DisclosureLevel | None = None,
    hourly_limit: int | None = None,
    daily_limit: int | None = None,
    peer_consented: bool = False,
    org_ceiling: PolicyObject | None = None,
) -> tuple[PolicyObject, bool, str]:
    """Enforce Claim 2 asymmetric policy update:

    - Widening (adding types, raising auto_max_level, increasing rate limits) requires `peer_consented=True`.
    - Narrowing (removing types, lowering auto_max_level, lowering rate limits) applies immediately & unilaterally.
    - Returns `(updated_policy, applied_immediately, reason)`.
    """
    widening_reasons: list[str] = []

    next_types = list(current.allowed_types) if allowed_types is None else list(dict.fromkeys(allowed_types))
    if set(next_types) - set(current.allowed_types):
        widening_reasons.append("added_types")

    next_auto = current.clamped_auto_max() if auto_max_level is None else DisclosureLevel(min(int(auto_max_level), 2))
    if auto_max_level is not None and int(auto_max_level) >= 3:
        return current, False, "l3_auto_prohibited"
    if int(next_auto) > int(current.clamped_auto_max()):
        widening_reasons.append("raised_auto_max_level")

    next_hourly = current.hourly_limit if hourly_limit is None else hourly_limit
    next_daily = current.daily_limit if daily_limit is None else daily_limit
    if next_hourly > current.hourly_limit or next_daily > current.daily_limit:
        widening_reasons.append("raised_rate_limit")

    if org_ceiling is not None:
        if int(next_auto) > int(org_ceiling.clamped_auto_max()):
            return current, False, "exceeds_org_ceiling"
        if set(next_types) - set(org_ceiling.allowed_types):
            return current, False, "types_exceed_org_ceiling"

    if widening_reasons and not peer_consented:
        return current, False, f"bilateral_consent_required:{','.join(widening_reasons)}"

    updated = current.model_copy(
        update={
            "allowed_types": next_types,
            "auto_max_level": next_auto,
            "hourly_limit": next_hourly,
            "daily_limit": next_daily,
            "version": current.version + 1,
        }
    )
    return updated, True, "updated_unilaterally" if not widening_reasons else "updated_bilaterally"


@dataclass
class RateLimitStatus:
    allowed: bool
    send_id: str
    hourly_used: int
    daily_used: int
    hourly_limit: int
    daily_limit: int
    next_available_at: str | None = None
    reason: str = ""


class RateLimitTracker:
    """Rolling 24-hour window rate limiter anchored to relay receipt time (§7.4, Patent Claim 49).

    Crucial guarantees:
    - Rejected attempts are NEVER added to the quota counters.
    - Rejections return `next_available_at` (when oldest blocking event expires) and `send_id`.
    - No automatic resend queue is maintained.
    """

    def __init__(self) -> None:
        self._events: dict[str, deque[datetime]] = {}

    def _prune(self, dq: deque[datetime], now: datetime) -> None:
        cutoff = now - timedelta(hours=24)
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def check_and_record(
        self,
        pairing_id: str,
        *,
        hourly_limit: int = DEFAULT_HOURLY_LIMIT,
        daily_limit: int = DEFAULT_DAILY_LIMIT,
        now: datetime | None = None,
        record_on_allow: bool = True,
    ) -> RateLimitStatus:
        ts = now or datetime.now(timezone.utc)
        send_id = f"snd_{uuid7()}"
        dq = self._events.setdefault(pairing_id, deque())
        self._prune(dq, ts)

        one_hour_ago = ts - timedelta(hours=1)
        hour_events = [t for t in dq if t > one_hour_ago]
        hourly_used = len(hour_events)
        daily_used = len(dq)

        if hourly_used >= hourly_limit:
            next_avail = hour_events[0] + timedelta(hours=1)
            return RateLimitStatus(
                allowed=False,
                send_id=send_id,
                hourly_used=hourly_used,
                daily_used=daily_used,
                hourly_limit=hourly_limit,
                daily_limit=daily_limit,
                next_available_at=next_avail.isoformat(timespec="seconds"),
                reason="hourly_rate_limited",
            )

        if daily_used >= daily_limit:
            next_avail = dq[0] + timedelta(hours=24)
            return RateLimitStatus(
                allowed=False,
                send_id=send_id,
                hourly_used=hourly_used,
                daily_used=daily_used,
                hourly_limit=hourly_limit,
                daily_limit=daily_limit,
                next_available_at=next_avail.isoformat(timespec="seconds"),
                reason="daily_rate_limited",
            )

        if record_on_allow:
            dq.append(ts)
            hourly_used += 1
            daily_used += 1

        return RateLimitStatus(
            allowed=True,
            send_id=send_id,
            hourly_used=hourly_used,
            daily_used=daily_used,
            hourly_limit=hourly_limit,
            daily_limit=daily_limit,
        )


@dataclass
class PolicyEvaluationContext:
    stage: str  # "adapter_stage1" | "relay_stage2"
    pairing_status: str
    policy: PolicyObject
    org_ceiling: PolicyObject | None
    msg_type: str
    declared_level: DisclosureLevel
    payload: dict[str, Any]
    thread_purpose: str | None
    payload_purpose: str
    classification: InfoClassification = InfoClassification.PUBLIC
    domain_id: str = "personal"
    is_cross_domain: bool = False
    thread_auto_round_trips: int = 0
    open_threads: int = 0
    peer_supported_types: set[str] | None = None
    registered_extensions: set[str] | None = None
    approval_hash_verified: bool = False
    owner_instruction_halt: bool = False
    first_message_to_peer: bool = False
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class PolicyVerdict:
    decision: PolicyDecision
    reason: str = ""
    field_levels: dict[str, DisclosureLevel] = field(default_factory=dict)
    computed_level: DisclosureLevel = DisclosureLevel.L0
    rate_limit: RateLimitStatus | None = None


def is_in_quiet_hours(quiet_hours: list[str], tz_name: str, now: datetime) -> bool:
    if len(quiet_hours) != 2:
        return False
    try:
        start, end = (time.fromisoformat(x) for x in quiet_hours)
        t = now.astimezone(ZoneInfo(tz_name)).time()
        return (start <= t or t < end) if start > end else (start <= t < end)
    except Exception:
        return False


def evaluate_policy(
    ctx: PolicyEvaluationContext,
    rate_tracker: RateLimitTracker | None = None,
) -> PolicyVerdict:
    """Execute deterministic dual-stage policy judgment (§6.3, §12.5, §1.6)."""
    # 0. P-18 Dominant Premise: explicit owner halt overrides everything
    if ctx.owner_instruction_halt:
        return PolicyVerdict(PolicyDecision.DENY, "owner_instruction_halt")

    # 1. Connection active & policy expiration
    if ctx.pairing_status != "paired":
        return PolicyVerdict(PolicyDecision.DENY, f"pairing_{ctx.pairing_status}")

    exp_dt = datetime.fromisoformat(ctx.policy.expires_at)
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    if ctx.now >= exp_dt:
        return PolicyVerdict(PolicyDecision.DENY, "policy_expired")

    # Effective intersection policy (Most restrictive wins)
    effective = compute_effective_policy(ctx.policy, ctx.org_ceiling)

    # 2. Field-level payload scoring & declared level verification (Claim 1(c), Claim 5)
    try:
        field_levels, top_level = validate_and_score_payload(
            ctx.msg_type,
            ctx.payload,
            registered_extensions=ctx.registered_extensions,
        )
    except PayloadValidationError as e:
        return PolicyVerdict(PolicyDecision.DENY, e.code)

    if int(ctx.declared_level) != int(top_level):
        return PolicyVerdict(
            PolicyDecision.DENY,
            f"level_mismatch:declared=L{int(ctx.declared_level)},computed=L{int(top_level)}",
            field_levels=field_levels,
            computed_level=top_level,
        )

    # 3. Type allowlist & peer capability negotiation intersection (Claim 6, Claim 7)
    is_ext = ctx.msg_type.startswith("x-")
    if not is_ext and ctx.msg_type not in effective.allowed_types:
        # Check if org blocked it while personal wanted it -> org ceiling denied
        if ctx.org_ceiling and ctx.msg_type not in ctx.org_ceiling.allowed_types:
            return PolicyVerdict(PolicyDecision.DENY, "org_ceiling_type_denied", field_levels, top_level)
        return PolicyVerdict(PolicyDecision.DENY, "type_not_allowed", field_levels, top_level)

    if ctx.peer_supported_types is not None and ctx.msg_type not in ctx.peer_supported_types:
        return PolicyVerdict(PolicyDecision.DENY, "unsupported_by_peer", field_levels, top_level)

    # 4. Enterprise classification check (Claim 21)
    if int(ctx.classification) > int(effective.classification_ceiling):
        return PolicyVerdict(PolicyDecision.DENY, "classification_exceeds_ceiling", field_levels, top_level)
    if ctx.is_cross_domain and int(ctx.classification) >= int(InfoClassification.CONFIDENTIAL):
        return PolicyVerdict(PolicyDecision.DENY, "confidential_cross_domain_blocked", field_levels, top_level)

    # 5. Purpose binding (Claim 3)
    if ctx.thread_purpose is not None and ctx.thread_purpose != ctx.payload_purpose:
        return PolicyVerdict(PolicyDecision.DENY, "purpose_mismatch", field_levels, top_level)

    # 6. Concurrent threads & round-trip limits (§4.3)
    if ctx.thread_purpose is None and ctx.open_threads >= effective.max_open_threads:
        return PolicyVerdict(PolicyDecision.DENY, "too_many_open_threads", field_levels, top_level)

    if ctx.thread_auto_round_trips >= effective.max_auto_round_trips:
        return PolicyVerdict(PolicyDecision.DENY, "round_trip_limit_handed_off", field_levels, top_level)

    # 7. Type-override ceiling vs auto cap, plus org ceiling enforcement
    auto_cap = int(effective.clamped_auto_max())
    override: TypeOverride | None = ctx.policy.type_overrides.get(ctx.msg_type)
    if override is not None:
        # Type override only applies to fields explicitly listed in override.fields, and NEVER lifts to L3
        # and NEVER overrides org_ceiling.
        ov_max = min(int(override.auto_max_level), 2)
        if ctx.org_ceiling is not None:
            ov_max = min(ov_max, int(ctx.org_ceiling.clamped_auto_max()))
        allowed_ov_fields = set(override.fields)
        non_ov_levels = [
            int(lvl) for fname, lvl in field_levels.items() if fname not in allowed_ov_fields
        ]
        max_non_ov = max(non_ov_levels, default=0)
        effective_auto_limit_for_msg = ov_max if max_non_ov <= auto_cap else auto_cap
    else:
        effective_auto_limit_for_msg = auto_cap

    # Org ceiling hard block: even owner/employee approval cannot exceed org hard ceiling or org type/classification ceiling (Claim 19(c))
    if ctx.org_ceiling is not None:
        org_hard_max = (
            int(ctx.org_ceiling.hard_max_level)
            if ctx.org_ceiling.hard_max_level is not None
            else int(ctx.org_ceiling.clamped_auto_max())
        )
        if int(top_level) > org_hard_max and not (int(top_level) >= 3 and ctx.org_ceiling.hard_max_level == DisclosureLevel.L3):
            return PolicyVerdict(PolicyDecision.DENY, "org_ceiling_exceeded", field_levels, top_level)
        if int(top_level) > org_hard_max:
            return PolicyVerdict(PolicyDecision.DENY, "org_ceiling_exceeded", field_levels, top_level)

    # 8. L3 structural auto-send ban (Claim 1(d), P-17)
    if int(top_level) >= int(DisclosureLevel.L3):
        if not ctx.approval_hash_verified:
            if ctx.stage == "adapter_stage1":
                return PolicyVerdict(PolicyDecision.NEED_APPROVAL, "l3_requires_owner_approval", field_levels, top_level)
            return PolicyVerdict(PolicyDecision.DENY, "l3_unapproved_at_relay", field_levels, top_level)

    # 9. Above auto ceiling (e.g. L2 when auto_max == L1)
    if int(top_level) > effective_auto_limit_for_msg and not ctx.approval_hash_verified:
        if ctx.stage == "adapter_stage1":
            return PolicyVerdict(PolicyDecision.NEED_APPROVAL, "above_auto_max_level", field_levels, top_level)
        # At relay stage 2, if policy itself doesn't forbid the type, check if approval hash is required
        if ctx.org_ceiling is not None:
            return PolicyVerdict(PolicyDecision.DENY, "org_ceiling_exceeded", field_levels, top_level)
        return PolicyVerdict(PolicyDecision.DENY, "approval_required_not_present", field_levels, top_level)

    # 10. Quiet hours / First message (Adapter Stage 1 only holds for owner confirmation)
    if ctx.stage == "adapter_stage1" and not ctx.approval_hash_verified:
        if ctx.first_message_to_peer:
            return PolicyVerdict(PolicyDecision.NEED_APPROVAL, "first_message_to_peer", field_levels, top_level)
        if is_in_quiet_hours(effective.quiet_hours, effective.timezone, ctx.now):
            return PolicyVerdict(PolicyDecision.NEED_APPROVAL, "quiet_hours", field_levels, top_level)

    # 11. Rolling 24h Rate Limit Check (§7.4, Claim 49)
    if rate_tracker is not None:
        rl = rate_tracker.check_and_record(
            ctx.policy.pairing_id,
            hourly_limit=effective.hourly_limit,
            daily_limit=effective.daily_limit,
            now=ctx.now,
            record_on_allow=(ctx.stage == "relay_stage2"),
        )
        if not rl.allowed:
            return PolicyVerdict(
                PolicyDecision.DENY,
                rl.reason,
                field_levels=field_levels,
                computed_level=top_level,
                rate_limit=rl,
            )
        return PolicyVerdict(PolicyDecision.ALLOW, "ok", field_levels, top_level, rate_limit=rl)

    return PolicyVerdict(PolicyDecision.ALLOW, "ok", field_levels, top_level)


class PolicyEngine:
    """Stateful wrapper around deterministic policy evaluation + rolling rate tracker."""

    def __init__(self) -> None:
        self.rate_tracker = RateLimitTracker()

    def evaluate(self, ctx: PolicyEvaluationContext) -> PolicyVerdict:
        return evaluate_policy(ctx, rate_tracker=self.rate_tracker)
