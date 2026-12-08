"""Enterprise Intranet Mesh & Hybrid Bridge Gateway (`§12`, `AT-17..24`, Patent `§§10–12`, Claims 19–25)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from tol_core.crypto import approval_subject_hash, canonical_json, sha256_hex, uuid7
from tol_core.models import (
    AssistantActorType,
    AssistantPersonality,
    DisclosureLevel,
    InfoClassification,
    PolicyObject,
    iso_utc,
)
from tol_core.policy_engine import compute_effective_policy
from tol_relay.ledger_ops import HashChainedAuditLedger


@dataclass
class OrgMember:
    idp_subject: str
    assistant_id: str
    department_code: str
    status: str = "active"  # active | suspended | ended
    successor_assistant_id: str | None = None
    actor_type: AssistantActorType = AssistantActorType.EMPLOYEE
    service_id: str | None = None
    supervisor_assistant_id: str | None = None
    instance_label: str = ""
    personality: AssistantPersonality | None = None


@dataclass
class BridgePair:
    bridge_id: str
    personal_domain_id: str
    enterprise_domain_id: str
    personal_assistant_id: str
    work_assistant_id: str
    personal_consented: bool = False
    work_employee_consented: bool = False
    org_policy_approved: bool = False
    allowed_types: set[str] = field(default_factory=lambda: {"schedule.negotiate", "schedule.availability"})
    max_level_work_to_personal: DisclosureLevel = DisclosureLevel.L1
    max_level_personal_to_work: DisclosureLevel = DisclosureLevel.L1
    active: bool = False


@dataclass
class B2BFederationPair:
    """Authorized B2B cross-organization federation channel (§12.8)."""

    federation_id: str
    org_a_domain: str
    org_b_domain: str
    org_a_assistant_id: str
    org_b_assistant_id: str
    org_a_approved: bool = False
    org_b_approved: bool = False
    allowed_types: set[str] = field(
        default_factory=lambda: {
            "propose",
            "counter",
            "accept",
            "decline",
            "query",
            "share",
            "schedule.negotiate",
            "schedule.availability",
        }
    )
    max_level: DisclosureLevel = DisclosureLevel.L2
    active: bool = False


class EnterpriseDomainManager:
    """Manages closed-intranet org members, SCIM/IdP lifecycle, org ceiling policy & admin separation (§12.4–12.5)."""

    def __init__(self, domain_id: str, org_ceiling: PolicyObject) -> None:
        self.domain_id = domain_id
        self.org_ceiling = org_ceiling
        self.members: dict[str, OrgMember] = {}  # assistant_id -> OrgMember
        self.audit = HashChainedAuditLedger(domain_id)

    def join_member(self, *, idp_subject: str, assistant_id: str, department_code: str, successor_id: str | None = None) -> OrgMember:
        m = OrgMember(
            idp_subject=idp_subject,
            assistant_id=assistant_id,
            department_code=department_code,
            status="active",
            successor_assistant_id=successor_id,
        )
        self.members[assistant_id] = m
        self.audit.append(actor_id="idp_scim", action="org.member_joined", target=assistant_id, detail={"department": department_code})
        return m

    def move_department(self, assistant_id: str, new_department_code: str) -> dict[str, Any]:
        m = self.members[assistant_id]
        old = m.department_code
        m.department_code = new_department_code
        self.audit.append(
            actor_id="idp_scim",
            action="org.member_moved",
            target=assistant_id,
            detail={"from_dept": old, "to_dept": new_department_code, "reconfirm_pairings_required": True},
        )
        return {"assistant_id": assistant_id, "old_dept": old, "new_dept": new_department_code, "reconfirm_pairings_required": True}

    def revoke_on_leaver(
        self,
        assistant_id: str,
        *,
        relay_service: Any = None,
        gateway: HybridBridgeGateway | None = None,
        handover_threads: list[str] | None = None,
    ) -> dict[str, Any]:
        """Claim 20 / AT-18: Immediately revoke key, terminate pairings, handover threads to successor, drop bridge allowlist."""
        m = self.members[assistant_id]
        m.status = "ended"
        revoked_pairings = 0
        if relay_service is not None:
            revoked_pairings = relay_service.revoke_assistant_by_admin(assistant_id, reason="org_leaver")

        handed_to: str | None = None
        if handover_threads and m.successor_assistant_id:
            handed_to = m.successor_assistant_id

        removed_bridges: list[str] = []
        if gateway is not None:
            removed_bridges = gateway.remove_work_identity(assistant_id)

        reassigned_agents: list[str] = []
        suspended_agents: list[str] = []
        for ag_id, ag in self.members.items():
            if ag_id == assistant_id or ag.status != "active":
                continue
            if ag.actor_type in (AssistantActorType.COMPANY_SERVICE, AssistantActorType.AI_AGENT_INTERN) and ag.supervisor_assistant_id == assistant_id:
                if m.successor_assistant_id:
                    ag.supervisor_assistant_id = m.successor_assistant_id
                    reassigned_agents.append(ag_id)
                else:
                    ag.status = "suspended"
                    suspended_agents.append(ag_id)
                    if relay_service is not None:
                        relay_service.revoke_assistant_by_admin(ag_id, reason="supervisor_leaver_no_successor")

        self.audit.append(
            actor_id="idp_scim",
            action="org.member_leaver_revoked",
            target=assistant_id,
            detail={
                "revoked_pairings": revoked_pairings,
                "handed_over_threads": handover_threads or [],
                "successor_assistant_id": handed_to,
                "removed_bridges": removed_bridges,
                "reassigned_agents": reassigned_agents,
                "suspended_agents": suspended_agents,
            },
        )
        return {
            "assistant_id": assistant_id,
            "status": "ended",
            "revoked_pairings": revoked_pairings,
            "handed_over_to": handed_to,
            "removed_bridges": removed_bridges,
            "reassigned_agents": reassigned_agents,
            "suspended_agents": suspended_agents,
        }

    def register_service_assistant(
        self,
        *,
        service_id: str,
        assistant_id: str,
        department_code: str,
        supervisor_assistant_id: str,
        personality: AssistantPersonality | None = None,
    ) -> OrgMember:
        """Register an enterprise service assistant instance (e.g., Customer Support, Booking)."""
        m = OrgMember(
            idp_subject=f"svc:{self.domain_id}:{service_id}",
            assistant_id=assistant_id,
            department_code=department_code,
            status="active",
            actor_type=AssistantActorType.COMPANY_SERVICE,
            service_id=service_id,
            supervisor_assistant_id=supervisor_assistant_id,
            instance_label=service_id,
            personality=personality,
        )
        self.members[assistant_id] = m
        self.audit.append(
            actor_id="org_admin",
            action="org.service_assistant_registered",
            target=assistant_id,
            detail={"service_id": service_id, "supervisor": supervisor_assistant_id, "persona": personality.persona_name if personality else None},
        )
        return m

    def register_agent_instance(
        self,
        *,
        instance_label: str,
        assistant_id: str,
        department_code: str,
        supervisor_assistant_id: str,
        service_id: str | None = None,
        personality: AssistantPersonality | None = None,
    ) -> OrgMember:
        """Register an individualized AI agent intern instance (e.g., Intern 1, Intern 2) under a human supervisor."""
        m = OrgMember(
            idp_subject=f"agent:{self.domain_id}:{instance_label}",
            assistant_id=assistant_id,
            department_code=department_code,
            status="active",
            actor_type=AssistantActorType.AI_AGENT_INTERN,
            service_id=service_id,
            supervisor_assistant_id=supervisor_assistant_id,
            instance_label=instance_label,
            personality=personality,
        )
        self.members[assistant_id] = m
        self.audit.append(
            actor_id="org_admin",
            action="org.agent_intern_registered",
            target=assistant_id,
            detail={"instance_label": instance_label, "supervisor": supervisor_assistant_id, "persona": personality.persona_name if personality else None},
        )
        return m

    def revoke_agent_instance(self, assistant_id: str, *, relay_service: Any = None, reason: str = "supervisor_revoked") -> dict[str, Any]:
        """Suspend an AI agent intern or service assistant and revoke its pairings on the relay."""
        m = self.members[assistant_id]
        m.status = "suspended"
        revoked_pairings = 0
        if relay_service is not None:
            revoked_pairings = relay_service.revoke_assistant_by_admin(assistant_id, reason=reason)
        self.audit.append(actor_id="org_admin", action="org.agent_instance_revoked", target=assistant_id, detail={"reason": reason, "revoked_pairings": revoked_pairings})
        return {"assistant_id": assistant_id, "status": "suspended", "revoked_pairings": revoked_pairings}

    def list_org_assistants(self, actor_type: AssistantActorType | None = None) -> list[dict[str, Any]]:
        """List active organization assistant instances, optionally filtered by AssistantActorType."""
        out: list[dict[str, Any]] = []
        for m in self.members.values():
            if m.status != "active":
                continue
            if actor_type is not None and m.actor_type != actor_type:
                continue
            out.append(
                {
                    "assistant_id": m.assistant_id,
                    "actor_type": m.actor_type.value,
                    "department_code": m.department_code,
                    "service_id": m.service_id,
                    "supervisor_assistant_id": m.supervisor_assistant_id,
                    "instance_label": m.instance_label,
                    "personality": m.personality.model_dump() if m.personality else None,
                }
            )
        return out

    def admin_read_body_attempt(self, admin_id: str, envelope_id: str) -> dict[str, Any]:
        """AT-19 / §12.4: Structurally forbid org admins from reading envelope bodies, and audit the attempt."""
        self.audit.append(
            actor_id=admin_id,
            action="org.admin_body_read_denied",
            target=envelope_id,
            detail={"reason": "structural_body_access_prohibited"},
        )
        return {"allowed": False, "reason": "structural_body_access_prohibited", "audited": True}


class HybridBridgeGateway:
    """Sole chokepoint between Personal Domain and Enterprise Work Domain (§12.6, Patent §§11–12, Claims 22–25)."""

    def __init__(self, personal_audit: HashChainedAuditLedger | None = None, work_audit: HashChainedAuditLedger | None = None) -> None:
        self.bridges: dict[str, BridgePair] = {}
        self.b2b_federations: dict[str, B2BFederationPair] = {}
        self.allowlist_by_pair: dict[tuple[str, str], str] = {}
        self.personal_audit = personal_audit or HashChainedAuditLedger("personal")
        self.work_audit = work_audit or HashChainedAuditLedger("enterprise")

    def register_b2b_federation(
        self,
        *,
        org_a_domain: str,
        org_b_domain: str,
        org_a_assistant_id: str,
        org_b_assistant_id: str,
        org_a_approved: bool = True,
        org_b_approved: bool = True,
        allowed_types: set[str] | None = None,
        max_level: DisclosureLevel = DisclosureLevel.L2,
    ) -> B2BFederationPair:
        """Register an authorized B2B cross-organization federation pair between service/employee/intern assistants."""
        fid = f"b2b_{uuid7()}"
        fed = B2BFederationPair(
            federation_id=fid,
            org_a_domain=org_a_domain,
            org_b_domain=org_b_domain,
            org_a_assistant_id=org_a_assistant_id,
            org_b_assistant_id=org_b_assistant_id,
            org_a_approved=org_a_approved,
            org_b_approved=org_b_approved,
            allowed_types=allowed_types
            or {"propose", "counter", "accept", "decline", "query", "share", "schedule.negotiate", "schedule.availability"},
            max_level=DisclosureLevel(min(int(max_level), int(DisclosureLevel.L2))),
            active=bool(org_a_approved and org_b_approved),
        )
        self.b2b_federations[fid] = fed
        return fed

    def forward_b2b_envelope(
        self,
        envelope: dict[str, Any],
        *,
        federation_id: str,
        sender_approved: bool = False,
        org_a_approved: bool = True,
        org_b_approved: bool = True,
    ) -> dict[str, Any]:
        """Forward an inter-company B2B envelope enforcing dual-org approval, classification/L3 block & field stripping."""
        fed = self.b2b_federations.get(federation_id)
        if fed is None or not fed.active or not (org_a_approved and org_b_approved):
            self._audit_deny(envelope, "b2b_federation", "b2b_federation_not_authorized")
            return {"delivered": False, "reason": "b2b_federation_not_authorized"}

        src = str(envelope["from"])
        dst = str(envelope["to"])
        if {src, dst} != {fed.org_a_assistant_id, fed.org_b_assistant_id}:
            self._audit_deny(envelope, "b2b_federation", "b2b_endpoint_mismatch")
            return {"delivered": False, "reason": "b2b_endpoint_mismatch"}

        cls_raw = str(envelope.get("classification", "PUBLIC")).upper()
        cls_val = InfoClassification[cls_raw] if cls_raw in InfoClassification.__members__ else InfoClassification.INTERNAL
        decl_level = DisclosureLevel(int(str(envelope.get("disclosure_level", "L1")).lstrip("L")))
        msg_type = str(envelope["type"])

        if int(cls_val) >= int(InfoClassification.CONFIDENTIAL):
            self._audit_deny(envelope, "b2b_federation", "classification_confidential_blocked")
            return {"delivered": False, "reason": "classification_confidential_blocked"}
        if int(decl_level) >= int(DisclosureLevel.L3):
            self._audit_deny(envelope, "b2b_federation", "l3_b2b_blocked_even_if_approved")
            return {"delivered": False, "reason": "l3_b2b_blocked_even_if_approved"}
        if msg_type not in fed.allowed_types:
            self._audit_deny(envelope, "b2b_federation", "type_not_in_b2b_allowlist")
            return {"delivered": False, "reason": "type_not_in_b2b_allowlist"}
        if int(decl_level) > int(fed.max_level) or (int(decl_level) == int(DisclosureLevel.L2) and not sender_approved):
            self._audit_deny(envelope, "b2b_federation", "b2b_level_or_sender_approval_required")
            return {"delivered": False, "reason": "b2b_level_or_sender_approval_required"}

        orig_payload = dict(envelope.get("payload", {}))
        stripped_keys = {"internal_cost", "margin", "employee_ssn", "salary", "internal_notes"}
        sanitized_payload = {k: v for k, v in orig_payload.items() if k not in stripped_keys}
        removed_fields = sorted(k for k in orig_payload if k in stripped_keys)

        origin_hash = approval_subject_hash(envelope)
        cross_id = f"b2bx_{uuid7()}"
        sanitized_env = {**envelope, "payload": sanitized_payload, "bridge_id": federation_id}
        sanitized_hash = approval_subject_hash(sanitized_env)
        audit_meta = {
            "cross_domain_id": cross_id,
            "federation_id": federation_id,
            "origin_hash": origin_hash,
            "sanitized_hash": sanitized_hash,
            "removed_fields": removed_fields,
        }
        self.work_audit.append(actor_id="b2b_gateway", action="b2b.forwarded", target=cross_id, detail=audit_meta)
        self.personal_audit.append(actor_id="b2b_gateway", action="b2b.forwarded", target=cross_id, detail=audit_meta)
        return {
            "delivered": True,
            "cross_domain_id": cross_id,
            "sanitized_envelope": sanitized_env,
            "origin_hash": origin_hash,
            "sanitized_hash": sanitized_hash,
            "removed_fields": removed_fields,
        }

    def register_self_bridge(
        self,
        *,
        personal_assistant_id: str,
        work_assistant_id: str,
        personal_domain_id: str = "personal",
        enterprise_domain_id: str = "enterprise",
        personal_consented: bool = True,
        work_employee_consented: bool = True,
        org_policy_approved: bool = True,
        allowed_types: set[str] | None = None,
    ) -> BridgePair:
        bid = f"brg_{uuid7()}"
        active = bool(personal_consented and work_employee_consented and org_policy_approved)
        pair = BridgePair(
            bridge_id=bid,
            personal_domain_id=personal_domain_id,
            enterprise_domain_id=enterprise_domain_id,
            personal_assistant_id=personal_assistant_id,
            work_assistant_id=work_assistant_id,
            personal_consented=personal_consented,
            work_employee_consented=work_employee_consented,
            org_policy_approved=org_policy_approved,
            allowed_types=allowed_types or {"schedule.negotiate", "schedule.availability"},
            active=active,
        )
        self.bridges[bid] = pair
        self.allowlist_by_pair[(personal_assistant_id, work_assistant_id)] = bid
        self.allowlist_by_pair[(work_assistant_id, personal_assistant_id)] = bid
        return pair

    def remove_work_identity(self, work_assistant_id: str) -> list[str]:
        removed: list[str] = []
        for bid, bp in self.bridges.items():
            if bp.work_assistant_id == work_assistant_id and bp.active:
                bp.active = False
                removed.append(bid)
                self.allowlist_by_pair.pop((bp.personal_assistant_id, bp.work_assistant_id), None)
                self.allowlist_by_pair.pop((bp.work_assistant_id, bp.personal_assistant_id), None)
        return removed

    def forward_envelope(
        self,
        envelope: dict[str, Any],
        *,
        direction: str,  # "work_to_personal" | "personal_to_work"
        sender_approved: bool = False,
        org_policy_approved: bool = False,
    ) -> dict[str, Any]:
        """Execute boundary policy check, dual approval check, field sanitization/downgrade, and dual-domain hash linkage."""
        src = str(envelope["from"])
        dst = str(envelope["to"])
        bid = self.allowlist_by_pair.get((src, dst))
        if not bid or not self.bridges[bid].active:
            self._audit_deny(envelope, direction, "bridge_not_authorized")
            return {"delivered": False, "reason": "bridge_not_authorized"}

        bp = self.bridges[bid]
        classification_raw = str(envelope.get("classification", "PUBLIC")).upper()
        cls_val = InfoClassification[classification_raw] if classification_raw in InfoClassification.__members__ else InfoClassification.INTERNAL
        decl_level = DisclosureLevel(int(str(envelope.get("disclosure_level", "L1")).lstrip("L")))
        msg_type = str(envelope["type"])

        # Structural L3 block & CONFIDENTIAL/SECRET block across boundary (OD-12, AT-22, Claim 21 & 23)
        if int(cls_val) >= int(InfoClassification.CONFIDENTIAL):
            self._audit_deny(envelope, direction, "classification_confidential_blocked")
            return {"delivered": False, "reason": "classification_confidential_blocked"}
        if int(decl_level) >= int(DisclosureLevel.L3):
            self._audit_deny(envelope, direction, "l3_cross_domain_blocked_even_if_approved")
            return {"delivered": False, "reason": "l3_cross_domain_blocked_even_if_approved"}

        if msg_type not in bp.allowed_types:
            self._audit_deny(envelope, direction, "type_not_in_bridge_allowlist")
            return {"delivered": False, "reason": "type_not_in_bridge_allowlist"}

        # Boundary max check + Dual approval (Claim 23)
        dir_cap = bp.max_level_work_to_personal if direction == "work_to_personal" else bp.max_level_personal_to_work
        if int(decl_level) > int(dir_cap) and not (sender_approved and org_policy_approved):
            self._audit_deny(envelope, direction, "dual_approval_required")
            return {"delivered": False, "reason": "dual_approval_required"}

        # Transform & Sanitize: strip sensitive fields and downgrade L2 -> L1 (Claim 22(c), AT-21)
        origin_hash = approval_subject_hash(envelope)
        orig_payload = dict(envelope.get("payload", {}))
        sanitized_payload: dict[str, Any] = {}
        removed_fields: list[str] = []

        if msg_type in ("schedule.negotiate", "schedule.availability"):
            blocks = []
            slots = orig_payload.get("free_slots") or orig_payload.get("busy_blocks") or orig_payload.get("slots") or []
            for s in slots:
                if isinstance(s, dict):
                    blocks.append({"start": s.get("start"), "end": s.get("end"), "label": "업무로 바쁨" if direction == "work_to_personal" else "개인 사정으로 불가"})
                else:
                    blocks.append({"slot": str(s), "label": "업무로 바쁨" if direction == "work_to_personal" else "개인 사정으로 불가"})
            sanitized_payload["busy_blocks"] = blocks
            sanitized_payload["purpose_code"] = orig_payload.get("purpose_code", "availability_sync")
            for k in orig_payload:
                if k not in ("free_slots", "busy_blocks", "slots", "purpose_code"):
                    removed_fields.append(k)
        else:
            for k, v in orig_payload.items():
                if k in ("title", "attendees", "location", "employee_id", "customer", "persona_card", "affect_signal"):
                    removed_fields.append(k)
                else:
                    sanitized_payload[k] = v

        # Downgrade disclosure level to <= L1, never upgrade (P-12 / §12.6)
        new_level = min(int(decl_level), 1)
        cross_id = f"xdom_{uuid7()}"
        sanitized_env = dict(envelope)
        sanitized_env["payload"] = sanitized_payload
        sanitized_env["disclosure_level"] = f"L{new_level}"
        sanitized_env["bridge_id"] = bid
        sanitized_env["transform_log"] = {
            "rule_version": "bridge-rules-v1",
            "removed_fields": sorted(removed_fields),
            "level_from": f"L{int(decl_level)}",
            "level_to": f"L{new_level}",
            "origin_hash": origin_hash,
            "cross_domain_id": cross_id,
        }
        sanitized_hash = approval_subject_hash(sanitized_env)

        # Dual-domain hash-linked audit WITHOUT storing body plaintext (Claim 24, AT-23)
        audit_meta = {
            "cross_domain_id": cross_id,
            "bridge_id": bid,
            "origin_hash": origin_hash,
            "sanitized_hash": sanitized_hash,
            "removed_fields": sorted(removed_fields),
            "direction": direction,
        }
        self.work_audit.append(actor_id="hybrid_bridge", action="bridge.forwarded", target=cross_id, detail=audit_meta)
        self.personal_audit.append(actor_id="hybrid_bridge", action="bridge.forwarded", target=cross_id, detail=audit_meta)

        return {
            "delivered": True,
            "cross_domain_id": cross_id,
            "sanitized_envelope": sanitized_env,
            "origin_hash": origin_hash,
            "sanitized_hash": sanitized_hash,
            "removed_fields": sorted(removed_fields),
        }

    def _audit_deny(self, envelope: dict[str, Any], direction: str, reason: str) -> None:
        eid = str(envelope.get("envelope_id", ""))
        detail = {"reason": reason, "direction": direction, "envelope_id": eid}
        self.work_audit.append(actor_id="hybrid_bridge", action="bridge.denied", target=eid, detail=detail)
        self.personal_audit.append(actor_id="hybrid_bridge", action="bridge.denied", target=eid, detail=detail)
