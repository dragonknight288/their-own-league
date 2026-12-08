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
