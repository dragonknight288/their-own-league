"""Extended Subsystem & Patent Claims 19–52 Tests:
- Enterprise Intranet & Hybrid Bridge Gateway (AT-17..AT-24, Claims 19–25)
- Persona Agent ('Another Me'), Location Claims & 7-State Event Twin (Claims 26–36)
- Pull-after-Push Wakeup Signal Broker & Hybrid Transport (Claims 37–41)
- Topic Room 2-Layer Mesh with Entry-Locked Ceilings & Epoch Encryption (§16, Claim 51)
- Ledger Governance Engine & Recovery Scan Manager (§§17–18, Claims 42–48)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from tol_core.client import InProcessRelayTransport, TolAdapterClient
from tol_core.crypto import TopicRoomCrypto, approval_subject_hash, canonical_json, generate_x25519_keypair, sha256_hex
from tol_core.models import (
    DisclosureLevel,
    InfoClassification,
    PersonaMode,
    PolicyObject,
    PrecisionLevel,
    TwinState,
    WakeupRules,
    iso_utc,
)
from tol_core.policy_engine import PolicyEvaluationContext, evaluate_policy
from tol_relay.hybrid_gateway import EnterpriseDomainManager, HybridBridgeGateway
from tol_relay.ledger_ops import LedgerGovernanceEngine, RecoveryScanManager
from tol_relay.persona_reality import (
    DelegationCharter,
    EventTwinEngine,
    PersonaEngine,
    PersonaProfile,
    PersonaProfileItem,
    RealityMeetupEngine,
)
from tol_relay.service import RelayService


def test_enterprise_intranet_and_hybrid_bridge_at17_to_at24():
    relay = RelayService()
    tr = InProcessRelayTransport(relay)

    # Enterprise org ceiling: max auto L1 (hard max L2), classification <= INTERNAL
    org_ceiling = PolicyObject(
        policy_id="org_pol_1",
        pairing_id="*",
        owner_assistant_id="org_admin",
        allowed_types=["propose", "counter", "accept", "decline", "schedule.negotiate", "work.handover"],
        auto_max_level=DisclosureLevel.L1,
        hard_max_level=DisclosureLevel.L2,
        classification_ceiling=InfoClassification.INTERNAL,
        expires_at=iso_utc(datetime.now(timezone.utc) + timedelta(days=365)),
    )
    relay.org_ceilings_by_domain["ent_corp"] = org_ceiling
    ent = EnterpriseDomainManager("ent_corp", org_ceiling)
    gw = HybridBridgeGateway(personal_audit=relay.audit, work_audit=ent.audit)

    # Register personal assistant + two enterprise assistants
    lee_personal = TolAdapterClient(tr, platform_id="tol-core")
    lee_work = TolAdapterClient(tr, platform_id="tol-core")
    minsu_work = TolAdapterClient(tr, platform_id="muse")
    lee_personal.mesh_register("Lee Personal", domain_id="personal")
    lee_work.mesh_register("Lee Work", domain_id="ent_corp")
    minsu_work.mesh_register("Minsu Work", domain_id="ent_corp")

    ent.join_member(idp_subject="idp_lee", assistant_id=lee_work.assistant_id or "", department_code="ENG", successor_id=minsu_work.assistant_id)
    ent.join_member(idp_subject="idp_minsu", assistant_id=minsu_work.assistant_id or "", department_code="ENG")

    # AT-19: Org admin body access must be structurally refused and audited
    admin_res = ent.admin_read_body_attempt("admin_kim", "env_123")
    assert not admin_res["allowed"] and admin_res["audited"]

    # AT-20 / Claim 19(c): Employee approval CANNOT override org hard_max_level or CONFIDENTIAL classification
    verdict_org = evaluate_policy(
        PolicyEvaluationContext(
            stage="relay_stage2",
            pairing_status="paired",
            policy=PolicyObject(
                policy_id="p_emp",
                pairing_id="pr_1",
                owner_assistant_id=lee_work.assistant_id or "",
                allowed_types=["propose", "counter", "accept", "decline", "schedule.negotiate"],
                auto_max_level=DisclosureLevel.L2,
                expires_at=iso_utc(datetime.now(timezone.utc) + timedelta(days=30)),
            ),
            org_ceiling=org_ceiling.model_copy(update={"hard_max_level": DisclosureLevel.L1}),
            msg_type="schedule.negotiate",
            declared_level=DisclosureLevel.L2,
            payload={"free_slots": ["09:00-10:00"], "timezone": "Asia/Seoul", "duration_min": 30},
            thread_purpose=None,
            payload_purpose="work_sync",
            approval_hash_verified=True,  # Even with employee approval -> DENIED!
        )
    )
    assert verdict_org.decision.value == "DENY"
    assert verdict_org.reason == "org_ceiling_exceeded"

    # Register Self-Bridge (Claim 22)
    bp = gw.register_self_bridge(
        personal_assistant_id=lee_personal.assistant_id or "",
        work_assistant_id=lee_work.assistant_id or "",
    )
    assert bp.active

    # AT-21: Work->Personal schedule envelope strips title/attendees & downgrades L2->L1 busy_blocks
    work_env = {
        "envelope_id": "env_w2p_1",
        "from": lee_work.assistant_id,
        "to": lee_personal.assistant_id,
        "domain_id": "ent_corp",
        "type": "schedule.negotiate",
        "disclosure_level": "L2",
        "classification": "INTERNAL",
        "payload": {
            "purpose_code": "availability_sync",
            "free_slots": [{"start": "2026-11-24T09:00", "end": "2026-11-24T12:00"}],
            "title": "Secret M&A Review",
            "attendees": ["CEO", "CFO"],
            "location": "Boardroom A",
        },
    }
    fwd = gw.forward_envelope(work_env, direction="work_to_personal", sender_approved=True, org_policy_approved=True)
    assert fwd["delivered"] is True
    san = fwd["sanitized_envelope"]
    assert san["disclosure_level"] == "L1"
    assert "title" not in san["payload"] and "attendees" not in san["payload"] and "location" not in san["payload"]
    assert san["payload"]["busy_blocks"][0]["label"] == "업무로 바쁨"
    assert san["transform_log"]["origin_hash"] == fwd["origin_hash"]

    # AT-22: L3 & CONFIDENTIAL blocked even with dual approval
    l3_env = {**work_env, "disclosure_level": "L3"}
    assert not gw.forward_envelope(l3_env, direction="work_to_personal", sender_approved=True, org_policy_approved=True)["delivered"]
    conf_env = {**work_env, "classification": "CONFIDENTIAL"}
    assert not gw.forward_envelope(conf_env, direction="work_to_personal", sender_approved=True, org_policy_approved=True)["delivered"]

    # AT-18 / Claim 20: Leaver revocation removes pairings, hands over threads, drops bridge allowlist
    inv = lee_work.mesh_create_invite("work pair")
    acc = minsu_work.mesh_accept_invite(inv["invite_code"])
    lee_work.mesh_confirm_pairing(acc["pairing_id"])
    minsu_work.mesh_confirm_pairing(acc["pairing_id"])
    rev = ent.revoke_on_leaver(lee_work.assistant_id or "", relay_service=relay, gateway=gw, handover_threads=["th_work_1"])
    assert rev["revoked_pairings"] == 1
    assert rev["handed_over_to"] == minsu_work.assistant_id
    assert bp.bridge_id in rev["removed_bridges"]


def test_persona_and_location_and_7state_event_twin():
    now = datetime.now(timezone.utc)
    prof = PersonaProfile(owner_id="owner_lee")
    eng = PersonaEngine(prof)
    eng.upsert_item(PersonaProfileItem("i1", "trait", "dining_pref", "quiet_japanese", confidence=0.92), owner_confirmed=True)
    # Expired emotion item must NOT be included
    eng.upsert_item(
        PersonaProfileItem("e1", "emotion", "stress", "exhausted", confidence=0.9, expires_at=now - timedelta(minutes=5)),
        owner_confirmed=True,
    )
    charter = DelegationCharter(
        charter_id="dlg_1",
        pairing_id="pair_1",
        allowed_modes=[PersonaMode.M1, PersonaMode.M2, PersonaMode.M4],
        allowed_topics=["dining", "payment_settlement"],
        min_confidence_threshold=0.75,
        allow_affect_signal=True,
    )

    # Normal dining delegation succeeds with notice & profile version hash (Claim 26)
    res = eng.evaluate_delegation(
        charter=charter,
        topic="dining",
        requested_mode=PersonaMode.M2,
        matter_importance=0.2,
        proposal_text="수요일 19시 조용한 일식집 어떨까요?",
        affect_state_for_action="low_bandwidth",
        now=now,
    )
    assert res["delegated"] is True
    meta = res["envelope_meta"]
    assert meta["persona_notice"] is True
    assert meta["profile_version_hash"] == prof.version_hash()
    assert "exhausted" not in str(meta)  # Raw emotion NEVER exits device (Claim 27)

    # Financial / contract topic always excluded (Claim 28)
    fin = eng.evaluate_delegation(charter=charter, topic="payment_settlement", requested_mode=PersonaMode.M4, matter_importance=0.1, proposal_text="Pay now", now=now)
    assert not fin["delegated"] and fin["handoff_to_owner"]
    assert not eng.attempt_peer_profiling()["allowed"]  # X-R4

    # Reality Location Claims + Stepwise Meetup (Claims 31–33)
    loc = RealityMeetupEngine()
    # Sensitive place auto-downgraded from PL-3 to PL-1
    s_claim = loc.build_location_claim(
        assistant_id="a1", pairing_id="p1", raw_lat=37.56, raw_lng=126.97, requested_pl=PrecisionLevel.PL_3, place_class="hospital"
    )
    assert s_claim["claim"].precision_level == PrecisionLevel.PL_1

    # PL-4 outside meetup session refused
    no_pl4 = loc.build_location_claim(assistant_id="a1", pairing_id="p1", raw_lat=37.56, raw_lng=126.97, requested_pl=PrecisionLevel.PL_4)
    assert not no_pl4["allowed"]

    # Open Meetup Session with bilateral owner approval -> PL-4 allowed, then purged on close
    mtp = loc.open_meetup_session(host_approved=True, peer_approved=True, scheduled_at=now + timedelta(hours=2), venue_p2="홍대 카페 A")
    ok_pl4 = loc.build_location_claim(
        assistant_id="a1", pairing_id="p1", raw_lat=37.56, raw_lng=126.97, requested_pl=PrecisionLevel.PL_4, meetup_session_id=mtp["session_id"], owner_approved_pl4=True
    )
    assert ok_pl4["allowed"]
    purged = loc.close_and_purge_meetup_session(mtp["session_id"])
    assert purged["purged_pl4_claims"] == 1

    # 7-State Event Twin (Claim 34)
    tw_eng = EventTwinEngine()
    twn = tw_eng.create_twin(
        real_event_id="cal_evt_99",
        title_public="동호회 정기 모임",
        scheduled_at=iso_utc(now + timedelta(days=3)),
        place_general="강남역 인근",
        host_assistant_id="host_a",
        paired_peers=["peer_b", "peer_c"],
    )
    assert tw_eng.join_attendee(twn.twin_id, "stranger_x")["reason"] == "not_paired_with_host"
    assert tw_eng.join_attendee(twn.twin_id, "peer_b")["joined"]
    w = tw_eng.post_whisper(twn.twin_id, sender_id="peer_b", recipient_id="host_a", body="late 10m")
    assert w["recipient_sees_sender"] == "peer_b"

    # Reality mismatch pauses twin
    mm = tw_eng.sync_reality_feedback(twn.twin_id, reported_real_state=TwinState.CANCELLED, host_confirmed=False)
    assert mm["mismatch"] is True and twn.mismatch_flagged
    assert not tw_eng.post_interaction(twn.twin_id, sender_id="peer_b", content="hi")["accepted"]

    # Host confirms completion -> transitions to COMPLETED then FROZEN read-only (Claim 34(f))
    fin_sync = tw_eng.sync_reality_feedback(twn.twin_id, reported_real_state=TwinState.COMPLETED, host_confirmed=True)
    assert fin_sync["state"] == TwinState.FROZEN.value
    assert not tw_eng.post_interaction(twn.twin_id, sender_id="peer_b", content="after freeze")["accepted"]
    assert tw_eng.replay(twn.twin_id, requester_id="peer_b")["allowed"]
    assert not tw_eng.replay(twn.twin_id, requester_id="peer_c")["allowed"]  # Was not termination subscriber

    # Moderator election 24h timeout -> FROZEN
    twn2 = tw_eng.create_twin(
        real_event_id="cal_evt_100",
        title_public="No Host",
        scheduled_at=iso_utc(now),
        place_general="Seoul",
        host_assistant_id="host_a",
        paired_peers=["peer_b"],
    )
    twn2.moderator_id = None
    twn2.election_started_at = now - timedelta(hours=25)
    to_res = tw_eng.check_moderator_election_timeout(twn2.twin_id, verifier_id="relay_1", now=now)
    assert to_res["frozen"] is True and twn2.state == TwinState.FROZEN


def test_wakeup_broker_topic_room_and_ledger_governance():
    relay = RelayService()
    tr = InProcessRelayTransport(relay)
    alice = TolAdapterClient(tr, platform_id="tol-core")
    bob = TolAdapterClient(tr, platform_id="muse")
    charlie = TolAdapterClient(tr, platform_id="tol-core")
    alice.mesh_register("Alice")
    bob.mesh_register("Bob")
    charlie.mesh_register("Charlie")

    inv = alice.mesh_create_invite("pair")
    acc = bob.mesh_accept_invite(inv["invite_code"])
    alice.mesh_confirm_pairing(acc["pairing_id"])
    bob.mesh_confirm_pairing(acc["pairing_id"])

    # Wakeup Broker (Claims 37–41): bodyless existence signal, L3 suppressed, WebSocket fallback -> reconnect
    pol_default = relay.pairings[acc["pairing_id"]].policy_by_owner[bob.assistant_id or ""]
    w1 = relay.wakeup_broker.on_envelope_stored(
        to_assistant_id=bob.assistant_id or "",
        thread_id="th_1",
        disclosure_level=DisclosureLevel.L1,
        latest_seq=1,
        policy=pol_default,
    )
    assert w1["decision"] == "sent" and "payload" not in w1["signal"]
    w_l2 = relay.wakeup_broker.on_envelope_stored(
        to_assistant_id=bob.assistant_id or "",
        thread_id="th_1",
        disclosure_level=DisclosureLevel.L2,
        latest_seq=2,
        policy=pol_default,
    )
    assert w_l2["decision"] == "sent_minimal" and w_l2["signal"]["thread_id_hash"] is None
    w_l3 = relay.wakeup_broker.on_envelope_stored(
        to_assistant_id=bob.assistant_id or "",
        thread_id="th_1",
        disclosure_level=DisclosureLevel.L3,
        latest_seq=3,
        policy=pol_default,
    )
    assert w_l3["decision"] == "suppressed" and w_l3["signal"] is None

    # Resident stream -> disconnect fallback -> reconnect cursor diff (Claim 40)
    relay.wakeup_broker.connect_resident(bob.assistant_id or "", cursor_seq=2)
    relay.wakeup_broker.disconnect_resident(bob.assistant_id or "")
    rec_res = relay.wakeup_broker.reconnect_resident(bob.assistant_id or "", latest_relay_seq=5)
    assert rec_res["gap_count"] == 3 and rec_res["pull_from_cursor"] == 2

    # Topic Room (§16, Claim 51)
    _, a_xpub = alice.vault.get_public_keys(alice.assistant_id or "")
    _, b_xpub = bob.vault.get_public_keys(bob.assistant_id or "")
    _, c_xpub = charlie.vault.get_public_keys(charlie.assistant_id or "")
    room = relay.topic_rooms.create_room(
        leader_id=alice.assistant_id or "",
        leader_x25519_pub=a_xpub,
        topic_purpose="weekend_trip",
        successor_chain=[bob.assistant_id or ""],
    )
    # Charlie is NOT paired with Alice -> refused join
    assert not relay.topic_rooms.invite_and_join(room.room_id, candidate_id=charlie.assistant_id or "", candidate_x25519_pub=c_xpub)["joined"]
    # Bob IS paired with Alice -> joins & epoch increments to 2
    j_bob = relay.topic_rooms.invite_and_join(room.room_id, candidate_id=bob.assistant_id or "", candidate_x25519_pub=b_xpub)
    assert j_bob["joined"] and j_bob["epoch"] == 2

    # Post encrypted & bucket-padded message with entry policy hash check
    pm = relay.topic_rooms.post_room_message(
        room.room_id,
        sender_id=bob.assistant_id or "",
        payload={"agenda": "Bring tent"},
        declared_level=DisclosureLevel.L1,
        claimed_policy_hash=j_bob["entry_policy_hash"],
    )
    assert pm["accepted"] and pm["padded_bucket_size"] == 256
    bob_xpriv = bob.vault._x_keys[bob.assistant_id][1]
    unwrapped = TopicRoomCrypto.unwrap_epoch_key(room.wrapped_epoch_keys[bob.assistant_id or ""], bob_xpriv, room.epoch)
    decrypted = TopicRoomCrypto.decrypt_room_payload(unwrapped, pm["envelope"]["sealed"], room_id=room.room_id)
    assert decrypted == {"agenda": "Bring tent"}

    # Leader succession promotes Bob to leader and rotates epoch to 3
    suc = relay.topic_rooms.trigger_leader_succession(room.room_id)
    assert suc["succeeded"] and suc["new_leader"] == bob.assistant_id and suc["epoch"] == 3

    # Ledger Governance (Claims 42–48 + §§17–18)
    gov = LedgerGovernanceEngine()
    now = datetime.now(timezone.utc)
    # Claim 43: 3x clock anomaly -> 시계 불신
    for k in range(3):
        ack_res = gov.check_policy_ack(
            ack_id="ack_1", sender_id="alice", policy_version=1, current_policy_version=1, ack_created_at=now - timedelta(hours=30), ledger_now=now
        )
    assert ack_res["status"] == "시계 불신" and ack_res["notify_owner"]

    # Claim 44: 72h delayed recovery & silence != consent
    rk = gov.initiate_key_recovery(assistant_id="a1", owner_id="lee", new_public_key="npk", paired_peers=["p1", "p2"], now=now)
    assert not gov.finalize_key_recovery(rk.recovery_id, now=now + timedelta(hours=12))["completed"]
    fin_rk = gov.finalize_key_recovery(rk.recovery_id, now=now + timedelta(hours=73))
    assert fin_rk["completed"] and fin_rk["silence_treated_as_consent"] is False

    # Claim 42 & 45: Judgment summary & Premise repromotion cap
    body = {"decision": "DENY", "detail": "x"}
    js = gov.register_and_verify_judgment_summary(
        judgment_id="j1",
        judged_at=iso_utc(now),
        reason_code="POLICY_DENIED",
        original_body=body,
        submitted_body_hash=sha256_hex(canonical_json(body)),
        now=now,
    )
    assert js.status == "대조 완료"
    gov.register_policy_change_premise("chg1", premise_id="j1", premise_valid=False)
    assert gov.attempt_repromotion("chg1")["allowed"]
    assert gov.attempt_repromotion("chg1")["allowed"]
    assert gov.attempt_repromotion("chg1", bilateral_consensus=False)["status"] == "영구 불가"

    # Claim 46: Atomic transition marker required & crash recovery
    q_item = gov.enqueue_unconfirmed_notification(pairing_id="p1", target_owner_id="lee", reason="deny")
    assert not gov.atomic_escalate_notification(q_item.item_id, marker_id="missing")["accepted"]
    mk = gov.write_transition_marker(q_item.item_id)
    assert len(gov.recover_uncommitted_markers()) == 1 and q_item.status == "에스컬레이션"

    # Claim 47 & 48 & §18.9: Simultaneous filing, resend blocklist, folding hash & recovery scan
    sim = gov.record_simultaneous_filing(filing_id="f1", filed_at=now, expiry_at=now, recount_k=1)
    assert sim["included"] and "산입 유지(1차)" in sim["tag"]
    bl = gov.archive_and_blocklist_resend("dec_1", resend_count_after_notice=3, now=now)
    assert bl["blocklisted"]
    fold = gov.compute_folding_hash(["req_b", "req_a", "req_c"])
    assert fold["hash_alg_id"] == "sha256-v1" and fold["folded_count"] == 3

    scan = RecoveryScanManager()
    assert scan.run_scan_cycle(items=[{"id": "1", "status": "보류"}], now=now)["status"] == "재개 보류"
    assert scan.run_scan_cycle(items=[{"id": "1", "status": "ok"}], now=now + timedelta(minutes=10))["skipped"]  # within 1h window
    assert scan.run_scan_cycle(items=[{"id": "1", "status": "ok"}], now=now + timedelta(hours=2))["processed"] == 1
