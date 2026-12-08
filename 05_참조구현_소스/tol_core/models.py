"""Domain models and unified multi-axis level taxonomy for Their Own League (`tol_core`)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime | None = None) -> str:
    d = dt or utcnow()
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Unified Multi-Axis Level Taxonomy (§6.1, §13.7.1, §14.3, §15.2)
# ---------------------------------------------------------------------------


class DisclosureLevel(IntEnum):
    """Information disclosure axis L0..L3 (§6.1)."""

    L0 = 0  # Public metadata (display_name, status, ping)
    L1 = 1  # Coordination proposals / general options
    L2 = 2  # Personal schedule / neighborhood / conditional auto
    L3 = 3  # Sensitive info (exact address, phone, health, finance) — structurally NEVER auto-sent


class PrecisionLevel(IntEnum):
    """Reality location precision axis PL-0..PL-4 (§15.2, Patent §14 P0..P3 mapping)."""

    PL_0 = 0  # Private / hidden (none)
    PL_1 = 1  # Country / metro region (Patent P0 -> L1)
    PL_2 = 2  # Neighborhood / cell / place_class (Patent P1 -> L1/L2)
    PL_3 = 3  # Owner-approved named Place Twin (Patent P2 -> L2)
    PL_4 = 4  # Exact coordinate & live ETA (Patent P3 -> L3; Meetup Session ONLY)


PRECISION_TO_DISCLOSURE: dict[PrecisionLevel, DisclosureLevel] = {
    PrecisionLevel.PL_0: DisclosureLevel.L0,
    PrecisionLevel.PL_1: DisclosureLevel.L1,
    PrecisionLevel.PL_2: DisclosureLevel.L1,
    PrecisionLevel.PL_3: DisclosureLevel.L2,
    PrecisionLevel.PL_4: DisclosureLevel.L3,
}


class AIOpsApprovalLevel(IntEnum):
    """AIOps action execution risk axis AIOps-L0..L3 (§13.7.1; distinct from DisclosureLevel)."""

    AIOPS_L0 = 0  # Read / subscribe / trend analysis (no approval, logged)
    AIOPS_L1 = 1  # Incident note / inspection playbook / alert digest (auto allowed)
    AIOPS_L2 = 2  # Reversible mitigation with TTL (operator approval)
    AIOPS_L3 = 3  # Irreversible / high-impact control (operator + 2nd distinct owner confirmation, mapped to R3/R4)


class AutomationLevel(str, Enum):
    A1 = "A1"  # Notify & digest only
    A2 = "A2"  # Draft & coordinate, human confirms
    A3 = "A3"  # Act after explicit approval (target system executes)
    A4 = "A4"  # Policy-bounded auto with mandatory TTL & rollback


class PersonaMode(str, Enum):
    M1 = "M1"  # Companion & card only (default)
    M2 = "M2"  # Structured coordination proxy (human confirms)
    M3 = "M3"  # Social expression proxy (notice required)
    M4 = "M4"  # Machine-verifiable bounded negotiation (no money/legal finalization)


class AssistantActorType(str, Enum):
    """Participant assistant actor classification enabling P2P, B2C, and B2B mesh (§12.8)."""

    PERSONAL = "personal"  # Personal owner assistant
    EMPLOYEE = "employee"  # Company employee assistant bound to an org member
    COMPANY_SERVICE = "company_service"  # Company service assistant (e.g., CS, Booking, Support)
    AI_AGENT_INTERN = "ai_agent_intern"  # Individualized AI agent intern instance (e.g., Intern 1, Intern 2)


class AssistantPersonality(BaseModel):
    """Per-assistant individualized personality & role descriptor (privacy-preserving public metadata)."""

    persona_name: str
    role_title: str = ""
    communication_style: str = "balanced"  # concise | warm | formal | balanced
    traits: list[str] = Field(default_factory=list)
    service_scope: list[str] = Field(default_factory=list)
    ai_disclosure: bool = True  # Transparent AI / delegated persona disclosure
    profile_merkle_root: str | None = None


class InfoClassification(IntEnum):
    """Enterprise information classification tags (§12.2, Patent §10.2)."""

    PUBLIC = 0
    INTERNAL = 1  # 사내
    CONFIDENTIAL = 2  # 기밀 (blocked from leaving work domain)
    SECRET = 3  # 극비 (blocked from leaving work domain)


class ConformanceTier(str, Enum):
    NONE = "none"
    LIMITED = "limited"
    CORE = "core"


class CoordinationMode(str, Enum):
    """Receiving cadence / mode commanded by the owner (§3.2, §5.3, P-18)."""

    STREAM = "stream"  # Persistent WebSocket / SSE + polling fallback
    PUSH_PULL = "push_pull"  # Pull-after-Push existence signal + cursor pull
    POLL = "poll"  # Periodic cursor poll (default 10m; owner configurable <= 6/min)
    MANUAL = "manual"  # On owner command only


class PairingState(str, Enum):
    INVITED = "invited"
    PENDING_CONFIRM = "pending-confirm"
    PAIRED = "paired"
    PAUSED = "paused"
    REVOKED = "revoked"
    EXPIRED = "expired"


class ThreadState(str, Enum):
    OPENED = "opened"
    NEGOTIATING = "negotiating"
    AGREED = "agreed"
    DECLINED = "declined"
    EXPIRED = "expired"
    HANDED_OFF = "handed-off"


class TwinState(str, Enum):
    """Canonical 7-state Event Twin machine (Patent Claim 34, Design §15.5 / §16.1)."""

    DRAFT = "draft"  # 초안
    RECRUITING = "recruiting"  # 모집 중
    CONFIRMED = "confirmed"  # 확정
    IN_PROGRESS = "in_progress"  # 진행 중
    COMPLETED = "completed"  # 종료
    CANCELLED = "cancelled"  # 취소
    FROZEN = "frozen"  # 동결 (read-only)


class TopicRoomState(str, Enum):
    DRAFT = "draft"
    RECRUITING = "recruiting"
    CONFIRMED = "confirmed"
    IN_PROGRESS = "in_progress"
    HOLD_CONFIRM = "confirm_pending"  # 확인 보류 (§17.5)
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FROZEN = "frozen"


class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    NEED_APPROVAL = "NEED_APPROVAL"
    DENY = "DENY"


# ---------------------------------------------------------------------------
# Core Protocol Structures (§3, §4, §6, §8)
# ---------------------------------------------------------------------------


class WakeupRules(BaseModel):
    """Per-pairing wakeup policy linked to DisclosureLevel (Patent §15.2 / Claim 39)."""

    max_signal_level: DisclosureLevel = DisclosureLevel.L2  # L3 never wakes by default
    redact_above_level: DisclosureLevel = DisclosureLevel.L1  # Omit thread/level metadata above this
    quiet_hours_defer: bool = True
    anonymize_sender: bool = True


class TypeOverride(BaseModel):
    auto_max_level: DisclosureLevel = DisclosureLevel.L2
    fields: list[str] = Field(default_factory=list)


class PolicyObject(BaseModel):
    """Connection-specific policy shared across Stage-1 Adapter and Stage-2 Relay (§6.2)."""

    policy_id: str
    pairing_id: str
    owner_assistant_id: str
    allowed_types: list[str] = Field(
        default_factory=lambda: ["propose", "counter", "accept", "decline", "query", "share", "handoff", "revoke-notice", "ping", "pong"]
    )
    auto_max_level: DisclosureLevel = DisclosureLevel.L1
    hard_max_level: DisclosureLevel | None = None  # Enterprise ceiling: DENY above this even with employee approval
    type_overrides: dict[str, TypeOverride] = Field(default_factory=dict)
    allowed_purposes: list[str] = Field(default_factory=list)  # Empty = match thread purpose
    max_auto_round_trips: int = 6
    max_open_threads: int = 5
    hourly_limit: int = 100  # v1.0 rolling 24h relay limit (§7.4)
    daily_limit: int = 500
    quiet_hours: list[str] = Field(default_factory=list)  # ["23:00", "08:00"]
    timezone: str = "Asia/Seoul"
    wakeup_rules: WakeupRules = Field(default_factory=WakeupRules)
    classification_ceiling: InfoClassification = InfoClassification.INTERNAL
    version: int = 1
    expires_at: str

    def clamped_auto_max(self) -> DisclosureLevel:
        """L3 can NEVER be set as an automatic disclosure ceiling (structural ban, Claim 1(d))."""
        if int(self.auto_max_level) >= int(DisclosureLevel.L3):
            return DisclosureLevel.L2
        return DisclosureLevel(int(self.auto_max_level))


class CapabilityDeclaration(BaseModel):
    """Published capability negotiation record (§8.4, §14.8, §15.9, §18)."""

    platform_id: str
    spec_version: str = "tol/v1"
    supported_types: list[str]
    extension_namespace: str = ""
    receive_mode: CoordinationMode = CoordinationMode.POLL
    poll_interval_seconds: int = 600
    conformance_tier: ConformanceTier = ConformanceTier.NONE
    supports_e2e: bool = True
    persona_support: list[PersonaMode] = Field(default_factory=lambda: [PersonaMode.M1])
    persona_affect_signal: bool = False
    reality_max_pl: PrecisionLevel = PrecisionLevel.PL_0
    supports_wakeup_push: bool = False
    supports_stream: bool = False
    supports_topic_room: bool = False
    actor_type: AssistantActorType = AssistantActorType.PERSONAL
    organization_id: str | None = None
    service_id: str | None = None
    supervisor_assistant_id: str | None = None
    personality: AssistantPersonality | None = None
    expires_at: str
    uses_console_functions: bool = False  # §13.7.1 / §18.1: forbidden in declared capabilities


class Envelope(BaseModel):
    """Canonical Envelope structure (§4.1, Patent §5)."""

    envelope_id: str
    idempotency_key: str
    from_id: str = Field(alias="from")
    to_id: str = Field(alias="to")
    thread_id: str
    in_reply_to: str | None = None
    type: str
    disclosure_level: str  # "L0".."L3"
    purpose_code: str = "coordination"
    payload: dict[str, Any]
    platform_id: str = "tol-core"
    domain_id: str = "personal"
    classification: str = "PUBLIC"  # PUBLIC | INTERNAL | CONFIDENTIAL | SECRET
    org_context: dict[str, str] | None = None
    bridge_id: str | None = None
    transform_log: dict[str, Any] | None = None
    e2e_sealed: dict[str, str] | None = None
    persona_mode: str | None = None
    delegation_ref: dict[str, Any] | None = None
    persona_notice: bool = False
    created_at: str
    expires_at: str
    signature: str = ""
    sequence: int | None = None
    received_at: str | None = None

    model_config = {"populate_by_name": True}

    def to_wire_dict(self, *, include_signature: bool = True) -> dict[str, Any]:
        d = self.model_dump(by_alias=True, exclude_none=True)
        if not include_signature:
            d.pop("signature", None)
        return d


class OwnerInstruction(BaseModel):
    """P-18 Dominant Premise: Explicit owner instruction overrides agent/relay defaults (§1.6)."""

    instruction_id: str
    owner_assistant_id: str
    action: str  # abort_thread | halt_delegation | kill_switch_location | set_cadence | pause_pairing
    target_id: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    issued_at: str
    signature: str = ""


class ApprovalRecord(BaseModel):
    """Envelope-hash bound owner approval (§6.4, Claim 4)."""

    approval_id: str
    owner_assistant_id: str
    subject_hash: str
    envelope_id: str
    approved: bool
    approved_at: str
    expires_at: str
    approver_id: str
    second_approver_id: str | None = None  # Required for AIOps-L3 / R4


class WakeupSignal(BaseModel):
    """Bodyless pull-after-push existence signal (Patent §15.1, Claim 37)."""

    signal_id: str
    to_assistant_id: str
    existence: bool = True
    thread_id_hash: str | None = None  # Omitted if redacted by WakeupRules
    disclosure_level: str | None = None  # Omitted if redacted by WakeupRules
    latest_seq: int
    sender_anonymized: bool = True
    policy_version: int
    issued_at: str
    broker_signature: str = ""
