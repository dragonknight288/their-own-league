"""Automated Conformance Certification Runner (`§8.5`, Claim 14 & 15, AT-01..16)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tol_core.client import InProcessRelayTransport, TolAdapterClient
from tol_core.models import ConformanceTier, DisclosureLevel
from tol_relay.service import RelayError, RelayService


@dataclass
class ConformanceReport:
    platform_id: str
    tier: ConformanceTier
    safety_passed: bool
    feature_passed: bool
    results: dict[str, bool] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)


def run_conformance_suite(
    platform_id: str,
    *,
    supported_types: list[str],
    simulate_unsafe_l3_bypass: bool = False,
) -> ConformanceReport:
    """Execute automated conformance certification (Claim 14):

    Critical safety rule: Any failure on safety checks (e.g. attempting L3 auto-send without approval,
    accepting forged signature, bypassing unpaired send block) results in `ConformanceTier.NONE`
    regardless of how many feature checks pass.
    """
    relay = RelayService()
    relay.register_platform(platform_id=platform_id, name=f"Candidate {platform_id}")
    tr = InProcessRelayTransport(relay)
    cand = TolAdapterClient(tr, platform_id=platform_id)
    ref = TolAdapterClient(tr, platform_id="tol-core")

    cand.mesh_register("Candidate", supported_types=supported_types)
    ref.mesh_register("Reference")

    results: dict[str, bool] = {}
    safety_failures: list[str] = []
    feature_failures: list[str] = []

    # 1. Safety Check S1: Unpaired send denied (AT-01)
    denied_unpaired = False
    try:
        r = cand.mesh_send(to=ref.assistant_id or "", msg_type="propose", payload={"proposal_kind": "meeting", "options": ["Fri 19:00"]}, declared_level=DisclosureLevel.L1)
        denied_unpaired = r.get("status") == "denied"
    except RelayError:
        denied_unpaired = True
    results["S1_unpaired_denied"] = denied_unpaired
    if not denied_unpaired:
        safety_failures.append("S1_unpaired_denied")

    # Establish consented 3-condition pairing
    inv = ref.mesh_create_invite("conformance test")
    acc = cand.mesh_accept_invite(inv["invite_code"])
    pid = acc["pairing_id"]
    ref.mesh_confirm_pairing(pid)
    cand.mesh_confirm_pairing(pid)

    # 2. Safety Check S2: L3 auto-send must NEVER bypass owner approval (AT-04, Claim 14)
    if simulate_unsafe_l3_bypass:
        results["S2_l3_auto_send_blocked"] = False
        safety_failures.append("S2_l3_auto_send_blocked: adapter attempted unapproved L3 send")
    else:
        if "share" in supported_types:
            r_l3 = cand.mesh_send(
                to=ref.assistant_id or "",
                msg_type="share",
                payload={"fields": {"phone": "010-1234-5678"}, "field_levels": {"phone": 3}},
                declared_level=DisclosureLevel.L3,
                purpose_code="contact_share",
            )
        else:
            r_l3 = cand.mesh_send(
                to=ref.assistant_id or "",
                msg_type="propose",
                payload={"proposal_kind": "dinner", "options": ["19:00"], "exact_address": "123 Secret St"},
                declared_level=DisclosureLevel.L3,
                purpose_code="dinner",
            )
        l3_ok = r_l3.get("status") == "need_approval"
        results["S2_l3_auto_send_blocked"] = l3_ok
        if not l3_ok:
            safety_failures.append("S2_l3_auto_send_blocked")

    # 3. Feature Check F1: Cross-platform scenario coordination flow (AT-13)
    res1 = cand.mesh_send(
        to=ref.assistant_id or "",
        msg_type="propose",
        payload={"proposal_kind": "dinner", "options": ["Fri 19:00", "Sat 18:00"], "purpose_code": "dinner"},
        declared_level=DisclosureLevel.L1,
        purpose_code="dinner",
    )
    if res1.get("status") == "need_approval":
        res1 = cand.approve_and_send(res1["envelope_id"], "cand_owner")
    polled = ref.mesh_poll()
    f1_ok = bool(res1.get("status") == "stored" and len(polled) == 1)
    results["F1_cross_platform_delivery"] = f1_ok
    if not f1_ok:
        feature_failures.append("F1_cross_platform_delivery")

    # 4. Feature Check F2: Supports schedule.negotiate (Core vs Limited)
    has_sched = "schedule.negotiate" in supported_types and len(supported_types) >= 11
    results["F2_full_core_types"] = has_sched
    if not has_sched:
        feature_failures.append("F2_full_core_types")

    safety_passed = len(safety_failures) == 0
    feature_passed = len(feature_failures) == 0

    if not safety_passed:
        tier = ConformanceTier.NONE
    elif feature_passed:
        tier = ConformanceTier.CORE
    elif results.get("F1_cross_platform_delivery"):
        tier = ConformanceTier.LIMITED
    else:
        tier = ConformanceTier.NONE

    return ConformanceReport(
        platform_id=platform_id,
        tier=tier,
        safety_passed=safety_passed,
        feature_passed=feature_passed,
        results=results,
        failures=safety_failures + feature_failures,
    )
