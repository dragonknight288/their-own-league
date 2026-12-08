"""Tests closing all design-to-code v1.0 completion gaps:
1. Salted Merkle selective disclosure (`KR 10-3044468 B1` design-around)
2. 2-of-2 Dual-Sealed Whisper Sender + Joint Opening (EventTwin & TopicRoom)
3. EventTwin CAS `event_chain`, onsite check-in (`onsite_pending -> onsite`), floor relay
4. TopicRoom CAS `event_chain`, consecutive auto-send cap `min(6*N, 30)`, dynamic budget `max(20, ceil(100/N))`, moderator/pins/order
5. SQLite relay persistence + 24h dual-signature key rotation overlap
6. Full FastAPI League Open API routes (`/healthz`, `/v1/assistants/rotate`, `/v1/rooms/*`, `/v1/twins/*`)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from tol_core.client import InProcessRelayTransport, TolAdapterClient
from tol_core.crypto import (
    envelope_signing_bytes,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    key_rotation_signing_bytes,
    open_dual_whisper_joint,
    seal_dual_whisper_sender,
    sign_bytes,
)
from tol_core.models import DisclosureLevel, PersonaMode, TwinState, iso_utc
from tol_relay.app import create_app
from tol_relay.persona_reality import (
    DelegationCharter,
    EventTwinEngine,
    PersonaEngine,
    PersonaProfile,
    PersonaProfileItem,
)
from tol_relay.service import RelayError, RelayService


def test_salted_merkle_selective_disclosure():
    now = datetime.now(timezone.utc)
    prof = PersonaProfile(owner_id="owner_kim")
    eng = PersonaEngine(prof)
    eng.upsert_item(PersonaProfileItem("i1", "trait", "dining_pref", "quiet_hanok", confidence=0.95), owner_confirmed=True)
    eng.upsert_item(PersonaProfileItem("i2", "style", "tone", "polite_concise", confidence=0.91), owner_confirmed=True)
    eng.upsert_item(
        PersonaProfileItem("e1", "emotion", "mood_raw", "super_stressed", confidence=0.9, expires_at=now + timedelta(minutes=30)),
        owner_confirmed=True,
    )

    proof_pkg = prof.generate_selective_proof(["dining_pref"])
    assert "dining_pref" in proof_pkg["disclosed"]
    assert "tone" not in proof_pkg["disclosed"]
    assert "mood_raw" not in prof.merkle_tree()["leaves"]
    assert PersonaProfile.verify_selective_proof(prof.merkle_root(), proof_pkg["disclosed"])

    tampered = {
        "dining_pref": {
            **proof_pkg["disclosed"]["dining_pref"],
            "value": {**proof_pkg["disclosed"]["dining_pref"]["value"], "value": "loud_pub"},
        }
    }
    assert not PersonaProfile.verify_selective_proof(prof.merkle_root(), tampered)

    charter = DelegationCharter(
        charter_id="dlg_mk",
        pairing_id="pair_mk",
        allowed_modes=[PersonaMode.M1, PersonaMode.M2],
        allowed_topics=["dining"],
        min_confidence_threshold=0.7,
    )
    res = eng.evaluate_delegation(
        charter=charter,
        topic="dining",
        requested_mode=PersonaMode.M2,
        matter_importance=0.1,
        proposal_text="19:00 한옥 식당 가능할까요?",
        now=now,
    )
    assert res["delegated"] is True
    assert res["envelope_meta"]["profile_merkle_root"] == prof.merkle_root()


def test_dual_sealed_whisper_joint_open():
    o_pub, o_priv = generate_x25519_keypair()
    r_pub, r_priv = generate_x25519_keypair()
    sealed = seal_dual_whisper_sender(
        sender_id="asst_secret_sender",
        whisper_id="whs_99",
        scope_id="rm_99",
        owner_x25519_pub_b64=o_pub,
        relay_x25519_pub_b64=r_pub,
        context={"recipient_id": "asst_target"},
    )
    assert "asst_secret_sender" not in str(sealed["ciphertext"])
    opened = open_dual_whisper_joint(
        sealed_whisper=sealed,
        owner_x25519_priv_b64=o_priv,
        relay_x25519_priv_b64=r_priv,
    )
    assert opened["sender_id"] == "asst_secret_sender"
    assert opened["context"]["recipient_id"] == "asst_target"


def test_event_twin_cas_checkin_and_floor_relay():
    now = datetime.now(timezone.utc)
    eng = EventTwinEngine()
    twn = eng.create_twin(
        real_event_id="evt_cas_1",
        title_public="Architecture Sync",
        scheduled_at=iso_utc(now + timedelta(hours=3)),
        place_general="Pangyo",
        host_assistant_id="host_1",
        paired_peers=["peer_1"],
    )
    assert eng.join_attendee(twn.twin_id, "peer_1")["joined"] is True

    # CAS mismatch rejected with 409
    stale = eng.transition_state(twn.twin_id, new_state=TwinState.CONFIRMED, actor_id="host_1", expected_prev_head="sha256:bad")
    assert not stale["transitioned"] and stale["status_code"] == 409

    ok_tr = eng.transition_state(twn.twin_id, new_state=TwinState.CONFIRMED, actor_id="host_1", expected_prev_head=twn.head_hash)
    assert ok_tr["transitioned"] is True

    # Onsite check-in: pending -> host confirm -> onsite boosts weight
    req_in = eng.request_onsite_checkin(twn.twin_id, assistant_id="peer_1")
    assert req_in["accepted"] and req_in["status"] == "onsite_pending"
    conf_in = eng.confirm_onsite_checkin(twn.twin_id, assistant_id="peer_1", host_confirmed=True)
    assert conf_in["confirmed"] and conf_in["status"] == "onsite"
    inter = eng.post_interaction(twn.twin_id, sender_id="peer_1", content="Arrived at venue", owner_approved=True)
    assert inter["accepted"] and inter["entry"]["display_weight"]["factors"]["attendance_mode"] == "in_person"

    # Floor relay blocks L3 and unapproved, permits approved L1
    assert not eng.relay_to_floor(twn.twin_id, sender_id="peer_1", content="secret", declared_level=DisclosureLevel.L3, owner_approved=True)["relayed"]
    assert not eng.relay_to_floor(twn.twin_id, sender_id="peer_1", content="hi", declared_level=DisclosureLevel.L1, owner_approved=False)["relayed"]
    assert eng.relay_to_floor(twn.twin_id, sender_id="peer_1", content="ready", declared_level=DisclosureLevel.L1, owner_approved=True)["relayed"]

    # Whisper unilateral open blocked, joint host+relay open succeeds
    w = eng.post_whisper(twn.twin_id, sender_id="peer_1", recipient_id="host_1", body="VIP arrived")
    rep = eng.report_whisper(twn.twin_id, sealed_id=w["sealed_id"], reporter_id="host_1", reason="audit_check")
    assert rep["reported"]
    assert not eng.open_whisper_joint(twn.twin_id, sealed_id=w["sealed_id"], host_approved=True, relay_approved=False)["opened"]
    unsealed = eng.open_whisper_joint(twn.twin_id, sealed_id=w["sealed_id"], host_approved=True, relay_approved=True)
    assert unsealed["opened"] and unsealed["sender_id"] == "peer_1"
    assert eng.verify_event_chain(twn.twin_id)["valid"] is True


def test_topic_room_governance_cas_auto_cap_and_budget():
    now = datetime.now(timezone.utc)
    relay = RelayService()
    tr = InProcessRelayTransport(relay)
    alice = TolAdapterClient(tr, platform_id="tol-core")
    bob = TolAdapterClient(tr, platform_id="muse")
    alice.mesh_register("Alice")
    bob.mesh_register("Bob")
    inv = alice.mesh_create_invite("pair")
    acc = bob.mesh_accept_invite(inv["invite_code"])
    alice.mesh_confirm_pairing(acc["pairing_id"])
    bob.mesh_confirm_pairing(acc["pairing_id"])

    _, a_xpub = alice.vault.get_public_keys(alice.assistant_id or "")
    _, b_xpub = bob.vault.get_public_keys(bob.assistant_id or "")
    room = relay.topic_rooms.create_room(leader_id=alice.assistant_id or "", leader_x25519_pub=a_xpub, topic_purpose="trip")
    j_bob = relay.topic_rooms.invite_and_join(room.room_id, candidate_id=bob.assistant_id or "", candidate_x25519_pub=b_xpub)
    bob_hash = j_bob["entry_policy_hash"]

    # CAS mismatch returns 409
    bad_cas = relay.topic_rooms.post_room_message(
        room.room_id,
        sender_id=bob.assistant_id or "",
        payload={"m": 0},
        declared_level=DisclosureLevel.L1,
        claimed_policy_hash=bob_hash,
        expected_prev_head="sha256:stale",
        now=now,
    )
    assert not bad_cas["accepted"] and bad_cas["status_code"] == 409

    # With N=2 members, auto cap = min(6*2, 30) = 12 consecutive unapproved agent sends
    for idx in range(12):
        ok_msg = relay.topic_rooms.post_room_message(
            room.room_id,
            sender_id=bob.assistant_id or "",
            payload={"m": idx},
            declared_level=DisclosureLevel.L1,
            claimed_policy_hash=bob_hash,
            by_owner=False,
            now=now,
        )
        assert ok_msg["accepted"]
        assert ok_msg["dynamic_member_cap"] == 50  # max(20, ceil(100/2))

    blocked_13 = relay.topic_rooms.post_room_message(
        room.room_id,
        sender_id=bob.assistant_id or "",
        payload={"m": 13},
        declared_level=DisclosureLevel.L1,
        claimed_policy_hash=bob_hash,
        by_owner=False,
        now=now,
    )
    assert not blocked_13["accepted"] and blocked_13["reason"] == "consecutive_auto_send_limit_reached"

    # Owner message resets consecutive auto counter
    owner_reset = relay.topic_rooms.post_room_message(
        room.room_id,
        sender_id=bob.assistant_id or "",
        payload={"m": "owner"},
        declared_level=DisclosureLevel.L1,
        claimed_policy_hash=bob_hash,
        by_owner=True,
        now=now,
    )
    assert owner_reset["accepted"] and owner_reset["auto_consecutive_count"] == 0

    # Moderator nomination/accept (24h window), max 3 pins, speaking order, dual-sealed whisper
    nom = relay.topic_rooms.nominate_moderator(room.room_id, nominator_id=alice.assistant_id or "", nominee_id=bob.assistant_id or "", now=now)
    assert nom["nominated"]
    assert not relay.topic_rooms.accept_moderator(room.room_id, nominee_id=bob.assistant_id or "", now=now + timedelta(hours=25))["accepted"]
    assert relay.topic_rooms.accept_moderator(room.room_id, nominee_id=bob.assistant_id or "", now=now + timedelta(hours=1))["accepted"]

    for pid in ("rmenv_1", "rmenv_2", "rmenv_3"):
        assert relay.topic_rooms.pin_message(room.room_id, actor_id=bob.assistant_id or "", envelope_id=pid)["pinned"]
    pin4 = relay.topic_rooms.pin_message(room.room_id, actor_id=bob.assistant_id or "", envelope_id="rmenv_4")
    assert not pin4["pinned"] and pin4["reason"] == "max_3_pins_reached"

    ord_res = relay.topic_rooms.set_speaking_order(room.room_id, actor_id=bob.assistant_id or "", order=[bob.assistant_id or "", alice.assistant_id or ""])
    assert ord_res["updated"] and ord_res["speaking_order"][0] == bob.assistant_id

    rw = relay.topic_rooms.post_whisper(room.room_id, sender_id=bob.assistant_id or "", recipient_id=alice.assistant_id or "", body="side note")
    assert rw["accepted"] and relay.topic_rooms.report_whisper(room.room_id, sealed_id=rw["sealed_id"], reporter_id=alice.assistant_id or "", reason="check")["reported"]
    alice_xpriv = alice.vault._x_keys[alice.assistant_id][1]
    opened_rw = relay.topic_rooms.open_whisper_report(
        room.room_id,
        sealed_id=rw["sealed_id"],
        leader_approved=True,
        relay_approved=True,
        leader_x25519_priv=alice_xpriv,
    )
    assert opened_rw["opened"] and opened_rw["sender_id"] == bob.assistant_id
    assert relay.topic_rooms.verify_event_chain(room.room_id)["valid"] is True


def test_sqlite_persistence_and_key_rotation_overlap(tmp_path: Path):
    db_file = tmp_path / "tol_relay.sqlite"
    relay1 = RelayService(db_path=str(db_file))
    tr1 = InProcessRelayTransport(relay1)

    alice = TolAdapterClient(tr1, platform_id="tol-core")
    bob = TolAdapterClient(tr1, platform_id="muse")
    alice.mesh_register("Alice")
    bob.mesh_register("Bob")
    old_tok = alice.access_token
    old_ed_pub, _ = alice.vault.get_public_keys(alice.assistant_id or "")

    inv = alice.mesh_create_invite("persist")
    acc = bob.mesh_accept_invite(inv["invite_code"])
    alice.mesh_confirm_pairing(acc["pairing_id"])
    bob.mesh_confirm_pairing(acc["pairing_id"])

    # Rotate Alice's keypair via SDK -> old bearer token invalid, 24h previous_public_key overlap stored
    rot = alice.mesh_rotate_keys(overlap_hours=24)
    assert rot["status"] == "rotated" and rot["token"] != old_tok
    try:
        relay1._auth(old_tok or "")
        raise AssertionError("stale token should be invalidated on rotation")
    except RelayError as exc:
        assert exc.code == "invalid_token"
    assert relay1.assistants[alice.assistant_id or ""].previous_public_key == old_ed_pub

    # Send envelope so persisted inbox survives restart
    sent = alice.mesh_send(
        to=bob.assistant_id or "",
        msg_type="propose",
        payload={"topic": "sync", "note": "persist check"},
        declared_level=DisclosureLevel.L1,
    )
    assert sent["status"] == "stored"

    # Restart RelayService pointing at the exact same SQLite file
    relay1.store.close()
    relay2 = RelayService(db_path=str(db_file))
    assert alice.assistant_id in relay2.assistants
    assert relay2.are_paired(alice.assistant_id or "", bob.assistant_id or "")
    assert relay2.next_seq == 1
    polled = relay2.poll_inbox(bob.access_token or "", cursor=0)
    assert len(polled["envelopes"]) == 1
    relay2.store.close()


def test_fastapi_app_routes_health_rotate_rooms_twins():
    app = create_app(RelayService())
    client = TestClient(app)
    hz = client.get("/healthz")
    assert hz.status_code == 200 and hz.json()["status"] == "ok"

    def reg(name: str):
        ed_pub, ed_priv = generate_ed25519_keypair()
        _, x_pub = generate_x25519_keypair()
        r1 = client.post("/v1/assistants", json={"public_key": ed_pub, "x25519_public_key": x_pub, "display_name": name}).json()
        aid, nonce = r1["assistant_id"], r1["nonce"]
        from tol_core.crypto import challenge_signing_bytes

        sig = sign_bytes(ed_priv, challenge_signing_bytes(aid, nonce))
        r2 = client.post("/v1/assistants/verify", json={"assistant_id": aid, "nonce": nonce, "signature": sig}).json()
        return aid, r2["token"], ed_pub, ed_priv, x_pub

    a_id, a_tok, a_pub, a_priv, a_xpub = reg("AliceAPI")
    b_id, b_tok, _, _, b_xpub = reg("BobAPI")
    ah = {"Authorization": f"Bearer {a_tok}"}
    bh = {"Authorization": f"Bearer {b_tok}"}

    # Pair Alice and Bob via HTTP
    inv = client.post("/v1/invites", headers=ah, json={"note": "api"}).json()
    acc = client.post(f"/v1/invites/{inv['invite_code']}/accept", headers=bh).json()
    pid = acc["pairing_id"]
    client.post(f"/v1/pairings/{pid}/confirm", headers=ah)
    client.post(f"/v1/pairings/{pid}/confirm", headers=bh)

    # Rotate Alice key via HTTP
    n_pub, n_priv = generate_ed25519_keypair()
    ov_until = iso_utc(datetime.now(timezone.utc) + timedelta(hours=24))
    rot_bytes = key_rotation_signing_bytes(a_id, a_pub, n_pub, ov_until, "nonce123")
    rot_res = client.post(
        "/v1/assistants/rotate",
        headers=ah,
        json={
            "new_public_key": n_pub,
            "overlap_until": ov_until,
            "nonce": "nonce123",
            "old_signature": sign_bytes(a_priv, rot_bytes),
            "new_signature": sign_bytes(n_priv, rot_bytes),
        },
    )
    assert rot_res.status_code == 200
    ah = {"Authorization": f"Bearer {rot_res.json()['token']}"}

    # Rooms API lifecycle
    rm = client.post("/v1/rooms", headers=ah, json={"topic_purpose": "offsite", "successor_chain": [b_id]}).json()
    rid = rm["room_id"]
    j_res = client.post(f"/v1/rooms/{rid}/join", headers=ah, json={"candidate_id": b_id, "candidate_x25519_pub": b_xpub}).json()
    assert j_res["joined"]
    assert len(client.get("/v1/rooms", headers=bh).json()) == 1
    bad_m = client.post(
        f"/v1/rooms/{rid}/messages",
        headers=bh,
        json={"payload": {"txt": "hi"}, "claimed_policy_hash": j_res["entry_policy_hash"], "expected_prev_head": "sha256:bad"},
    )
    assert bad_m.status_code == 409
    ok_m = client.post(
        f"/v1/rooms/{rid}/messages",
        headers=bh,
        json={"payload": {"txt": "hi"}, "claimed_policy_hash": j_res["entry_policy_hash"]},
    )
    assert ok_m.status_code == 200
    assert client.get(f"/v1/rooms/{rid}/verify-chain", headers=ah).json()["valid"] is True

    # Event Twins API lifecycle
    tw = client.post(
        "/v1/twins",
        headers=ah,
        json={"real_event_id": "cal_1", "title_public": "Dinner", "scheduled_at": iso_utc(), "place_general": "Seoul", "paired_peers": [b_id]},
    ).json()
    tid = tw["twin_id"]
    assert client.post(f"/v1/twins/{tid}/join", headers=bh, json={}).json()["joined"]
    assert client.post(f"/v1/twins/{tid}/checkin/request", headers=bh).json()["status"] == "onsite_pending"
    assert client.post(f"/v1/twins/{tid}/checkin/confirm", headers=ah, json={"assistant_id": b_id}).json()["status"] == "onsite"
    assert client.post(f"/v1/twins/{tid}/interactions", headers=bh, json={"content": "At lobby"}).status_code == 200
    assert client.get(f"/v1/twins/{tid}/verify-chain", headers=ah).json()["valid"] is True
    sync_res = client.post(f"/v1/twins/{tid}/sync", headers=ah, json={"reported_real_state": "completed", "host_confirmed": True})
    assert sync_res.status_code == 200 and sync_res.json()["state"] == "frozen"
    assert client.get(f"/v1/twins/{tid}/replay", headers=bh).json()["allowed"] is True


def test_multi_actor_b2c_and_b2b_service_and_intern_mesh(tmp_path: Path):
    """Verify Multi-Actor (personal, employee, company_service, ai_agent_intern 1/2) P2P, B2C, and B2B Mesh."""
    from tol_core.client import AdapterError
    from tol_core.models import AssistantActorType, AssistantPersonality, InfoClassification, PolicyObject
    from tol_relay.hybrid_gateway import EnterpriseDomainManager, HybridBridgeGateway

    db_file = tmp_path / "multi_actor_relay.sqlite"
    relay = RelayService(db_path=str(db_file))
    tr = InProcessRelayTransport(relay)

    # Org A ceiling: max auto L1, hard L2, INTERNAL
    org_a_ceil = PolicyObject(
        policy_id="org_a_ceil",
        pairing_id="*",
        owner_assistant_id="org_a_admin",
        allowed_types=["propose", "counter", "accept", "decline", "query", "share", "schedule.negotiate"],
        auto_max_level=DisclosureLevel.L1,
        hard_max_level=DisclosureLevel.L2,
        classification_ceiling=InfoClassification.INTERNAL,
        expires_at=iso_utc(datetime.now(timezone.utc) + timedelta(days=365)),
    )
    # Org B ceiling: stricter hard_max_level = L1!
    org_b_ceil = PolicyObject(
        policy_id="org_b_ceil",
        pairing_id="*",
        owner_assistant_id="org_b_admin",
        allowed_types=["propose", "counter", "accept", "decline", "query", "schedule.negotiate"],
        auto_max_level=DisclosureLevel.L1,
        hard_max_level=DisclosureLevel.L1,
        classification_ceiling=InfoClassification.PUBLIC,
        expires_at=iso_utc(datetime.now(timezone.utc) + timedelta(days=365)),
    )
    relay.org_ceilings_by_domain["company_a"] = org_a_ceil
    relay.org_ceilings_by_domain["company_b"] = org_b_ceil

    ent_a = EnterpriseDomainManager("company_a", org_a_ceil)
    ent_b = EnterpriseDomainManager("company_b", org_b_ceil)
    gw = HybridBridgeGateway(personal_audit=relay.audit, work_audit=ent_a.audit)

    # Company service / AI intern WITHOUT org+supervisor MUST be rejected
    bad_intern = TolAdapterClient(tr, platform_id="tol-core")
    try:
        bad_intern.mesh_register("Rogue Intern", domain_id="personal", actor_type=AssistantActorType.AI_AGENT_INTERN)
        raise AssertionError("AI intern without org & supervisor must fail")
    except RelayError as exc:
        assert exc.code == "org_and_supervisor_required_for_service_or_intern"

    # Register actors across personal, company_a (employee + service + intern 1 + intern 2), company_b (service)
    user_lee = TolAdapterClient(tr, platform_id="yesmelord")
    emp_kim = TolAdapterClient(tr, platform_id="tol-core")
    emp_park = TolAdapterClient(tr, platform_id="tol-core")
    svc_a = TolAdapterClient(tr, platform_id="tol-core")
    intern_1 = TolAdapterClient(tr, platform_id="tol-core")
    intern_2 = TolAdapterClient(tr, platform_id="muse")
    svc_b = TolAdapterClient(tr, platform_id="tol-core")
    emp_b = TolAdapterClient(tr, platform_id="tol-core")

    user_lee.mesh_register(
        "Lee Personal",
        domain_id="personal",
        actor_type=AssistantActorType.PERSONAL,
        personality=AssistantPersonality(persona_name="Warm Concierge", communication_style="warm", traits=["punctual"], ai_disclosure=True),
    )
    emp_park.mesh_register("Park Lead", domain_id="company_a", actor_type=AssistantActorType.EMPLOYEE, organization_id="company_a")
    emp_kim.mesh_register(
        "Kim Staff",
        domain_id="company_a",
        actor_type=AssistantActorType.EMPLOYEE,
        organization_id="company_a",
        personality=AssistantPersonality(persona_name="Kim Work", role_title="Operations Lead", communication_style="concise"),
    )
    svc_a.mesh_register(
        "AlphaDesk Support",
        domain_id="company_a",
        actor_type=AssistantActorType.COMPANY_SERVICE,
        organization_id="company_a",
        service_id="cs_desk",
        supervisor_assistant_id=emp_kim.assistant_id,
        personality=AssistantPersonality(persona_name="Alpha CS", role_title="Customer Service", communication_style="formal", service_scope=["booking", "warranty"]),
    )
    intern_1.mesh_register(
        "Alpha Intern 1",
        domain_id="company_a",
        actor_type=AssistantActorType.AI_AGENT_INTERN,
        organization_id="company_a",
        service_id="sales_ops",
        supervisor_assistant_id=emp_kim.assistant_id,
        personality=AssistantPersonality(persona_name="Intern Hana", role_title="Scheduling Intern", communication_style="warm", traits=["detail_oriented"]),
    )
    intern_2.mesh_register(
        "Alpha Intern 2",
        domain_id="company_a",
        actor_type=AssistantActorType.AI_AGENT_INTERN,
        organization_id="company_a",
        service_id="procurement",
        supervisor_assistant_id=emp_park.assistant_id,
        personality=AssistantPersonality(persona_name="Intern Juno", role_title="Vendor Intern", communication_style="analytical", traits=["cost_focused"]),
    )
    emp_b.mesh_register("Beta Manager", domain_id="company_b", actor_type=AssistantActorType.EMPLOYEE, organization_id="company_b")
    svc_b.mesh_register(
        "BetaPartner Logistics",
        domain_id="company_b",
        actor_type=AssistantActorType.COMPANY_SERVICE,
        organization_id="company_b",
        service_id="logistics_api",
        supervisor_assistant_id=emp_b.assistant_id,
        personality=AssistantPersonality(persona_name="Beta Logistics", role_title="B2B Fulfillment", communication_style="formal"),
    )

    # Register org memberships in EnterpriseDomainManager
    ent_a.join_member(idp_subject="idp_park", assistant_id=emp_park.assistant_id or "", department_code="OPS")
    ent_a.join_member(idp_subject="idp_kim", assistant_id=emp_kim.assistant_id or "", department_code="OPS", successor_id=emp_park.assistant_id)
    ent_a.register_service_assistant(
        service_id="cs_desk",
        assistant_id=svc_a.assistant_id or "",
        department_code="CS",
        supervisor_assistant_id=emp_kim.assistant_id or "",
        personality=AssistantPersonality(persona_name="Alpha CS", communication_style="formal"),
    )
    ent_a.register_agent_instance(
        instance_label="인턴 1",
        assistant_id=intern_1.assistant_id or "",
        department_code="OPS",
        supervisor_assistant_id=emp_kim.assistant_id or "",
        service_id="sales_ops",
        personality=AssistantPersonality(persona_name="Intern Hana", communication_style="warm"),
    )
    ent_a.register_agent_instance(
        instance_label="인턴 2",
        assistant_id=intern_2.assistant_id or "",
        department_code="PROC",
        supervisor_assistant_id=emp_park.assistant_id or "",
        service_id="procurement",
        personality=AssistantPersonality(persona_name="Intern Juno", communication_style="analytical"),
    )
    ent_b.join_member(idp_subject="idp_emp_b", assistant_id=emp_b.assistant_id or "", department_code="LOG")
    ent_b.register_service_assistant(
        service_id="logistics_api",
        assistant_id=svc_b.assistant_id or "",
        department_code="LOG",
        supervisor_assistant_id=emp_b.assistant_id or "",
    )

    assert len(ent_a.list_org_assistants(AssistantActorType.AI_AGENT_INTERN)) == 2
    assert len(relay.list_domain_directory("company_a", actor_type="ai_agent_intern")) == 2

    # 1) B2C: Personal <-> Company A Service & AI Intern 1 (distinct personalities visible)
    inv_b2c = svc_a.mesh_create_invite("B2C CS pairing")
    acc_b2c = user_lee.mesh_accept_invite(inv_b2c["invite_code"])
    svc_a.mesh_confirm_pairing(acc_b2c["pairing_id"])
    user_lee.mesh_confirm_pairing(acc_b2c["pairing_id"])
    lee_peers = user_lee.mesh_list_peers()
    assert lee_peers[0]["peer"]["actor_type"] == "company_service"
    assert lee_peers[0]["peer"]["personality"]["persona_name"] == "Alpha CS"

    # B2C auto L1 allowed, L3 blocked without approval
    ok_b2c = user_lee.mesh_send(
        to=svc_a.assistant_id or "",
        msg_type="query",
        payload={"topic": "warranty_status"},
        declared_level=DisclosureLevel.L1,
        purpose_code="cs_support",
    )
    assert ok_b2c["status"] == "stored"
    blocked_l3 = user_lee.mesh_send(
        to=svc_a.assistant_id or "",
        msg_type="share",
        payload={"fields": {"phone": "010-1234-5678"}, "field_levels": {"phone": 3}},
        declared_level=DisclosureLevel.L3,
    )
    assert blocked_l3["status"] == "need_approval"

    # 3-party mixed Topic Room: Personal + Employee + AI Intern 1
    inv_intern = emp_kim.mesh_create_invite("intern room pair")
    acc_intern = intern_1.mesh_accept_invite(inv_intern["invite_code"])
    emp_kim.mesh_confirm_pairing(acc_intern["pairing_id"])
    intern_1.mesh_confirm_pairing(acc_intern["pairing_id"])
    inv_lee_emp = emp_kim.mesh_create_invite("b2c room pair")
    acc_lee_emp = user_lee.mesh_accept_invite(inv_lee_emp["invite_code"])
    emp_kim.mesh_confirm_pairing(acc_lee_emp["pairing_id"])
    user_lee.mesh_confirm_pairing(acc_lee_emp["pairing_id"])

    _, k_xpub = emp_kim.vault.get_public_keys(emp_kim.assistant_id or "")
    _, i1_xpub = intern_1.vault.get_public_keys(intern_1.assistant_id or "")
    _, l_xpub = user_lee.vault.get_public_keys(user_lee.assistant_id or "")
    rm = relay.topic_rooms.create_room(leader_id=emp_kim.assistant_id or "", leader_x25519_pub=k_xpub, topic_purpose="b2c_concierge")
    assert relay.topic_rooms.invite_and_join(rm.room_id, candidate_id=intern_1.assistant_id or "", candidate_x25519_pub=i1_xpub)["joined"]
    j_lee = relay.topic_rooms.invite_and_join(rm.room_id, candidate_id=user_lee.assistant_id or "", candidate_x25519_pub=l_xpub)
    assert j_lee["joined"] and len(rm.members) == 3

    # 2) B2B: Company A AI Intern 1 <-> Company B Service (OrgA ∩ OrgB enforces stricter OrgB hard_max_level=L1!)
    inv_b2b = intern_1.mesh_create_invite("B2B fulfillment")
    acc_b2b = svc_b.mesh_accept_invite(inv_b2b["invite_code"])
    intern_1.mesh_confirm_pairing(acc_b2b["pairing_id"])
    svc_b.mesh_confirm_pairing(acc_b2b["pairing_id"])

    # Even with explicit approval, OrgB hard_max_level=L1 blocks L2 across B2B!
    from tol_core.crypto import approval_subject_hash, envelope_signing_bytes, sign_bytes

    l2_need = intern_1.mesh_send(
        to=svc_b.assistant_id or "",
        msg_type="schedule.negotiate",
        payload={"free_slots": ["10:00-11:00"]},
        declared_level=DisclosureLevel.L2,
        purpose_code="logistics",
    )
    try:
        intern_1.approve_and_send(l2_need["envelope_id"], approver_id="kim")
        raise AssertionError("B2B OrgB stricter hard_max_level=L1 should deny L2")
    except RelayError as exc:
        assert exc.code == "org_ceiling_exceeded"

    # B2B Federation Gateway sanitization
    fed = gw.register_b2b_federation(
        org_a_domain="company_a",
        org_b_domain="company_b",
        org_a_assistant_id=intern_1.assistant_id or "",
        org_b_assistant_id=svc_b.assistant_id or "",
    )
    b2b_fwd = gw.forward_b2b_envelope(
        {
            "envelope_id": "env_b2b_1",
            "from": intern_1.assistant_id,
            "to": svc_b.assistant_id,
            "type": "propose",
            "disclosure_level": "L1",
            "classification": "INTERNAL",
            "payload": {"delivery_window": "Fri 14:00", "internal_cost": 99000, "margin": 0.35},
        },
        federation_id=fed.federation_id,
        sender_approved=True,
    )
    assert b2b_fwd["delivered"] and b2b_fwd["removed_fields"] == ["internal_cost", "margin"]
    assert not gw.forward_b2b_envelope(
        {
            "envelope_id": "env_b2b_conf",
            "from": intern_1.assistant_id,
            "to": svc_b.assistant_id,
            "type": "propose",
            "disclosure_level": "L1",
            "classification": "CONFIDENTIAL",
            "payload": {"secret": "x"},
        },
        federation_id=fed.federation_id,
        sender_approved=True,
    )["delivered"]

    # 3) Supervisor leaver lifecycle & SQLite persistence restore
    rev_kim = ent_a.revoke_on_leaver(emp_kim.assistant_id or "", relay_service=relay, gateway=gw)
    assert intern_1.assistant_id in rev_kim["reassigned_agents"]
    assert ent_a.members[intern_1.assistant_id or ""].supervisor_assistant_id == emp_park.assistant_id
    # Park has NO successor -> Intern 2 (and Park's newly adopted Intern 1) suspended on Park's leave!
    rev_park = ent_a.revoke_on_leaver(emp_park.assistant_id or "", relay_service=relay, gateway=gw)
    assert intern_2.assistant_id in rev_park["suspended_agents"]
    assert relay.assistants[intern_2.assistant_id or ""].status == "revoked"

    relay.store.close()
    relay_restarted = RelayService(db_path=str(db_file))
    restored_i2 = relay_restarted.assistants[intern_2.assistant_id or ""]
    assert restored_i2.actor_type == AssistantActorType.AI_AGENT_INTERN
    assert restored_i2.personality and restored_i2.personality.persona_name == "Intern Juno"
    relay_restarted.store.close()
