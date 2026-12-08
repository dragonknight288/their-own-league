"""Control Plane vs. Agent Runtime Tool Separation (`tol_core`).

Implements Design v1.0 & Deployment Guide Step 2 (`§5.1`, `§5.2`, `§7.5`):
- `OwnerControlPlane`: Owner-authenticated UI/control-plane operations ONLY
  (key registration/rotation, invites, SAS pairing confirmation, policy updates,
  revocation, Out-of-Band approval cards, and P-18 OwnerInstruction overrides).
- `AgentMeshToolkit`: LLM-callable tool surface strictly limited to
  `mesh_list_peers`, `mesh_send`, `mesh_poll`, `mesh_get_thread`, and
  `mesh_propose_schedule`. All control-plane/approval calls raise
  `AdapterError("control_plane_operation_forbidden_for_agent")`, and `mesh_poll`
  withholds `injection_flagged` envelopes while tagging safe outputs with
  `<untrusted_mesh_data>`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tol_core.approval import ApprovalCard, ApprovalCardManager
from tol_core.client import INJECTION_PATTERNS, AdapterError, TolAdapterClient
from tol_core.models import DisclosureLevel, InfoClassification, OwnerInstruction

if TYPE_CHECKING:
    from tol_core.delivery import DeliveryManager
    from tol_core.storage import QuarantineInboxStore


CONTROL_PLANE_TOOL_NAMES = frozenset(
    {
        "mesh_register",
        "mesh_create_invite",
        "mesh_accept_invite",
        "mesh_confirm_pairing",
        "mesh_set_policy",
        "mesh_revoke",
        "approve_and_send",
        "approve_card",
        "reject_card",
        "rotate_keys",
        "issue_owner_instruction",
    }
)

AGENT_ALLOWED_TOOLS = frozenset(
    {
        "mesh_list_peers",
        "mesh_send",
        "mesh_poll",
        "mesh_get_thread",
        "mesh_propose_schedule",
        "mesh_room_post",
    }
)


def _coerce_level(raw: DisclosureLevel | int | str) -> DisclosureLevel:
    if isinstance(raw, DisclosureLevel):
        return raw
    if isinstance(raw, int):
        return DisclosureLevel(raw)
    txt = str(raw).strip().upper()
    if txt.startswith("L") and txt[1:].isdigit():
        return DisclosureLevel(int(txt[1:]))
    return DisclosureLevel(int(txt))


class OwnerControlPlane:
    """Owner-only privileged control plane (never exposed to the LLM runtime)."""

    def __init__(
        self,
        client: TolAdapterClient,
        *,
        delivery: DeliveryManager | None = None,
        approvals: ApprovalCardManager | None = None,
    ) -> None:
        self.client = client
        self.delivery = delivery
        self.approvals = approvals or client.approval_manager

    def register_assistant(
        self,
        display_name: str,
        *,
        domain_id: str = "personal",
        supported_types: list[str] | None = None,
        supports_e2e: bool = True,
        actor_type: str = "personal",
        organization_id: str | None = None,
        service_id: str | None = None,
        supervisor_assistant_id: str | None = None,
        personality: dict[str, Any] | Any = None,
    ) -> dict[str, Any]:
        res = self.client.mesh_register(
            display_name,
            domain_id=domain_id,
            supported_types=supported_types,
            supports_e2e=supports_e2e,
            actor_type=actor_type,
            organization_id=organization_id,
            service_id=service_id,
            supervisor_assistant_id=supervisor_assistant_id,
            personality=personality,
        )
        if self.delivery is not None:
            self.delivery.activate_default_schedule()
        return res

    def create_invite(self, note: str = "", initial_policy: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.client.mesh_create_invite(note=note, initial_policy=initial_policy)

    def accept_invite(self, invite_code: str) -> dict[str, Any]:
        return self.client.mesh_accept_invite(invite_code)

    def confirm_pairing(self, pairing_id: str) -> dict[str, Any]:
        return self.client.mesh_confirm_pairing(pairing_id)

    def set_policy(self, pairing_id: str, **updates: Any) -> dict[str, Any]:
        return self.client.mesh_set_policy(pairing_id, **updates)

    def revoke(self, pairing_id: str | None = None, reason: str = "owner_revoked") -> dict[str, Any]:
        res = self.client.mesh_revoke(pairing_id, reason=reason)
        if self.delivery is not None:
            if pairing_id is None:
                self.delivery.deactivate_schedule()
            else:
                active = [p for p in self.client.mesh_list_peers() if p.get("status") == "paired"]
                if not active:
                    self.delivery.deactivate_schedule()
        return res

    def list_pending_approvals(self) -> list[ApprovalCard]:
        if self.approvals is not None:
            return self.approvals.list_pending_cards()
        cards: list[ApprovalCard] = []
        mgr = ApprovalCardManager()
        for held in self.client.pending_approvals.values():
            cards.append(mgr.create_card(held["envelope"], held.get("reason", "requires_approval")))
        return cards

    def approve_and_send_card(
        self,
        card_or_envelope_id: str,
        *,
        approver_id: str,
        channel: str = "oob_ui_card",
        second_approver_id: str | None = None,
        promote_to_policy: bool = False,
    ) -> dict[str, Any]:
        if channel != "oob_ui_card":
            raise AdapterError(
                "approval_channel_forbidden",
                "Approvals must come from Out-of-Band UI card, never chat/voice/agent",
            )
        envelope_id = card_or_envelope_id
        if self.approvals is not None:
            card = self.approvals.get_card(card_or_envelope_id) or self.approvals.get_card_by_envelope(card_or_envelope_id)
            if card is not None:
                envelope_id = card.envelope_id
        return self.client.approve_and_send(
            envelope_id,
            approver_id,
            channel=channel,
            second_approver_id=second_approver_id,
            promote_to_policy=promote_to_policy,
        )

    def reject_card(self, card_id: str, *, approver_id: str) -> ApprovalCard:
        if self.approvals is None:
            raise AdapterError("approval_manager_unavailable")
        card = self.approvals.reject_card(card_id, approver_id=approver_id)
        self.client.pending_approvals.pop(card.envelope_id, None)
        return card

    def issue_owner_instruction(self, instruction: OwnerInstruction) -> dict[str, Any]:
        if instruction.action == "pause_pairing" and instruction.target_id:
            return self.client.mesh_revoke(instruction.target_id, reason="owner_pause_instruction")
        if self.delivery is not None and instruction.action == "set_cadence":
            return {"status": "applied", **self.delivery.apply_owner_cadence(instruction)}
        self.client.apply_owner_instruction(instruction)
        return {"status": "applied", "action": instruction.action, "target_id": instruction.target_id}

    def rotate_keys(self, overlap_hours: int = 24) -> dict[str, Any]:
        if not self.client.assistant_id:
            raise AdapterError("not_registered")
        if hasattr(self.client.transport, "post_rotate_key"):
            return self.client.mesh_rotate_keys(overlap_hours=overlap_hours)
        rotate_fn = getattr(self.client.vault, "rotate_keys", None)
        if rotate_fn is None:
            raise AdapterError("key_rotation_unsupported")
        return rotate_fn(self.client.assistant_id, overlap_hours=overlap_hours)


class AgentMeshToolkit:
    """Sandboxed LLM tool interface strictly limited to safe `mesh_*` operations (§5.2)."""

    def __init__(
        self,
        client: TolAdapterClient,
        *,
        quarantine: QuarantineInboxStore | None = None,
        include_room_tools: bool = False,
    ) -> None:
        self.client = client
        self.quarantine = quarantine or client.quarantine_store
        self.include_room_tools = include_room_tools

    def get_tool_schemas(self, *, format: str = "universal", include_room_tools: bool | None = None) -> list[dict[str, Any]]:
        specs = [
            {
                "name": "mesh_list_peers",
                "description": "List paired peer assistants and effective disclosure policies.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
            {
                "name": "mesh_send",
                "description": (
                    "Submit a coordination proposal or message through Stage-1 deterministic policy checks. "
                    "L3 sensitive items automatically pause for an Out-of-Band owner approval card."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "to": {"type": "string", "description": "Recipient assistant_id (mesh_...)."},
                        "msg_type": {"type": "string", "description": "Core or negotiated x-* message type."},
                        "payload": {"type": "object", "description": "Structured coordination payload."},
                        "declared_level": {
                            "type": "string",
                            "enum": ["L0", "L1", "L2", "L3"],
                            "description": "Disclosure sensitivity level of payload.",
                        },
                        "purpose_code": {"type": "string", "default": "coordination"},
                        "thread_id": {"type": "string"},
                        "in_reply_to": {"type": "string"},
                        "e2e_encrypt": {"type": "boolean", "default": False},
                    },
                    "required": ["to", "msg_type", "payload", "declared_level"],
                },
            },
            {
                "name": "mesh_propose_schedule",
                "description": "Propose meeting time slots using structured schedule.negotiate envelope.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "slots": {"type": "array", "items": {"type": "string"}},
                        "purpose_code": {"type": "string", "default": "scheduling"},
                        "declared_level": {"type": "string", "enum": ["L1", "L2"], "default": "L1"},
                        "thread_id": {"type": "string"},
                    },
                    "required": ["to", "slots"],
                },
            },
            {
                "name": "mesh_poll",
                "description": "Poll verified inbound envelopes. Returns untrusted DATA tagged safely with <untrusted_mesh_data>.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
            {
                "name": "mesh_get_thread",
                "description": "Inspect the current state and verified messages of a coordination thread.",
                "parameters": {
                    "type": "object",
                    "properties": {"thread_id": {"type": "string"}},
                    "required": ["thread_id"],
                },
            },
        ]
        use_room = self.include_room_tools if include_room_tools is None else include_room_tools
        if use_room:
            specs.append(
                {
                    "name": "mesh_room_post",
                    "description": "Post a policy-checked message to a Topic Room (subject to entry ceiling & auto-send limits).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "room_id": {"type": "string"},
                            "payload": {"type": "object"},
                            "claimed_policy_hash": {"type": "string"},
                            "declared_level": {"type": "string", "enum": ["L0", "L1", "L2"]},
                            "expected_prev_head": {"type": "string"},
                        },
                        "required": ["room_id", "payload", "claimed_policy_hash"],
                    },
                }
            )

        if format == "openai":
            return [
                {
                    "type": "function",
                    "function": {
                        "name": s["name"],
                        "description": s["description"],
                        "parameters": s["parameters"],
                    },
                }
                for s in specs
            ]
        if format in ("anthropic", "mcp"):
            return [
                {
                    "name": s["name"],
                    "description": s["description"],
                    "input_schema": s["parameters"],
                }
                for s in specs
            ]
        return [{**s, "input_schema": s["parameters"]} for s in specs]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = dict(arguments or {})

        if name in CONTROL_PLANE_TOOL_NAMES:
            raise AdapterError(
                "control_plane_operation_forbidden_for_agent",
                f"Agent runtime is not permitted to invoke control-plane operation: {name}",
            )
        if name not in AGENT_ALLOWED_TOOLS:
            raise AdapterError("unknown_agent_tool", f"Unsupported agent tool: {name}")

        if name == "mesh_list_peers":
            return {"peers": self.client.mesh_list_peers()}

        if name == "mesh_send":
            # Agent runtime can NEVER inject an ApprovalRecord; only OOB Control Plane can approve.
            cls_name = str(args.get("classification", "PUBLIC")).upper()
            cls_val = (
                InfoClassification[cls_name]
                if cls_name in InfoClassification.__members__
                else InfoClassification.PUBLIC
            )
            return self.client.mesh_send(
                to=str(args["to"]),
                msg_type=str(args["msg_type"]),
                payload=dict(args["payload"]),
                declared_level=_coerce_level(args["declared_level"]),
                purpose_code=str(args.get("purpose_code", "coordination")),
                thread_id=args.get("thread_id"),
                in_reply_to=args.get("in_reply_to"),
                classification=cls_val,
                e2e_encrypt=bool(args.get("e2e_encrypt", False)),
                approval=None,
            )

        if name == "mesh_propose_schedule":
            return self.client.mesh_send(
                to=str(args["to"]),
                msg_type="schedule.negotiate",
                payload={"slots": list(args["slots"])},
                declared_level=_coerce_level(args.get("declared_level", "L1")),
                purpose_code=str(args.get("purpose_code", "scheduling")),
                thread_id=args.get("thread_id"),
                e2e_encrypt=bool(args.get("e2e_encrypt", False)),
                approval=None,
            )

        if name == "mesh_poll":
            items = self.client.mesh_poll()
            safe_items = [it for it in items if not it.get("injection_flagged")]
            flagged_count = len(items) - len(safe_items)
            return {
                "untrusted_data_tag": "<untrusted_mesh_data>",
                "safe_items": safe_items,
                "quarantined_injection_count": flagged_count,
            }

        if name == "mesh_room_post":
            return self.client.mesh_room_post(
                room_id=str(args["room_id"]),
                payload=dict(args["payload"]),
                claimed_policy_hash=str(args["claimed_policy_hash"]),
                declared_level=_coerce_level(args.get("declared_level", "L1")),
                by_owner=False,
                expected_prev_head=args.get("expected_prev_head"),
            )

        # mesh_get_thread
        th = dict(self.client.mesh_get_thread(str(args["thread_id"])))
        raw_envs = list(th.get("envelopes", []))
        safe_envs: list[dict[str, Any]] = []
        flagged_count = 0
        for env in raw_envs:
            note = str((env.get("payload") or {}).get("note", "") or "")
            if any(pat.search(note) for pat in INJECTION_PATTERNS):
                flagged_count += 1
            else:
                safe_envs.append(env)
        th["envelopes"] = safe_envs
        th["untrusted_data_tag"] = "<untrusted_mesh_data>"
        th["quarantined_injection_count"] = flagged_count
        return th
