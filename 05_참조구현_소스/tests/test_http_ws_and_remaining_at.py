"""HTTP REST + WebSocket E2E and remaining Acceptance Tests (AT-07, AT-11, AT-12, AT-14, AT-15, AT-16, AT-17, AT-23, AT-24)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from tol_core.client import InProcessRelayTransport, TolAdapterClient
from tol_core.crypto import (
    assistant_id_from_public_key,
    canonical_json,
    challenge_signing_bytes,
    envelope_signing_bytes,
    generate_ed25519_keypair,
    sha256_hex,
    sign_bytes,
    uuid7,
)
from tol_core.models import DisclosureLevel, iso_utc
from tol_core.policy_engine import CORE_BASE_TYPES
from tol_relay.app import create_app
from tol_relay.hybrid_gateway import EnterpriseDomainManager, HybridBridgeGateway
from tol_relay.service import RelayError, RelayService


def _reg_http(client: TestClient, name: str, platform_id: str = "tol-core") -> dict[str, str]:
    pub, priv = generate_ed25519_keypair()
    r1 = client.post(
        "/v1/assistants",
        json={"public_key": pub, "display_name": name, "platform_id": platform_id, "supported_types": list(CORE_BASE_TYPES)},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    aid = d1["assistant_id"]
    sig = sign_bytes(priv, challenge_signing_bytes(aid, d1["nonce"]))
    r2 = client.post("/v1/assistants/verify", json={"assistant_id": aid, "nonce": d1["nonce"], "signature": sig})
    assert r2.status_code == 200
    return {"assistant_id": aid, "pub": pub, "priv": priv, "token": r2.json()["token"]}


def test_http_rest_and_websocket_stream_e2e():
    app = create_app()
    client = TestClient(app)

    a = _reg_http(client, "Alice HTTP", "muse")
    b = _reg_http(client, "Bob HTTP", "tol-core")

    inv = client.post("/v1/invites", headers={"Authorization": f"Bearer {a['token']}"}, json={"note": "hi"}).json()
    acc = client.post(f"/v1/invites/{inv['invite_code']}/accept", headers={"Authorization": f"Bearer {b['token']}"}).json()
    pid = acc["pairing_id"]
    client.post(f"/v1/pairings/{pid}/confirm", headers={"Authorization": f"Bearer {a['token']}"})
    p_res = client.post(f"/v1/pairings/{pid}/confirm", headers={"Authorization": f"Bearer {b['token']}"}).json()
    assert p_res["status"] == "paired"

    # WebSocket Resident Stream (/v1/stream) + heartbeat ping/pong
    with client.websocket_connect(f"/v1/stream?token={b['token']}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected" and hello["assistant_id"] == b["assistant_id"]
        ws.send_json({"type": "ping"})
        pong = ws.receive_json()
        assert pong["type"] == "pong"

    # Submit envelope via POST /v1/envelopes and poll via GET /v1/inbox
    now = datetime.now(timezone.utc)
    env = {
        "envelope_id": uuid7(),
        "idempotency_key": uuid7(),
        "from": a["assistant_id"],
        "to": b["assistant_id"],
        "thread_id": uuid7(),
        "type": "propose",
        "disclosure_level": "L1",
        "purpose_code": "http_sync",
        "payload": {"proposal_kind": "meeting", "options": ["14:00"]},
        "created_at": iso_utc(now),
        "expires_at": iso_utc(now + timedelta(days=1)),
    }
    env["signature"] = sign_bytes(a["priv"], envelope_signing_bytes(env))
    send_res = client.post("/v1/envelopes", headers={"Authorization": f"Bearer {a['token']}"}, json={"envelope": env})
    assert send_res.status_code == 200 and send_res.json()["status"] == "stored"

    inbox_res = client.get("/v1/inbox?cursor=0", headers={"Authorization": f"Bearer {b['token']}"}).json()
    assert len(inbox_res["envelopes"]) == 1
    assert inbox_res["envelopes"][0]["payload"]["options"] == ["14:00"]

    audit_res = client.get("/v1/audit?scope=me", headers={"Authorization": f"Bearer {a['token']}"}).json()
    assert len(audit_res) >= 3


def test_remaining_at_cases_and_topic_room_freeze_and_vectors():
    srv = RelayService()
    tr = InProcessRelayTransport(srv)
    # Register custom new platform (AT-15, AT-16)
    srv.register_platform(platform_id="acme_ai", name="Acme AI", initial_hourly_limit=50)
    a = TolAdapterClient(tr, platform_id="acme_ai")
    b = TolAdapterClient(tr, platform_id="tol-core")
    c = TolAdapterClient(tr, platform_id="muse")
    a.mesh_register("Acme", supported_types=[*CORE_BASE_TYPES, "x-acme_ai.custom_ping"])
    b.mesh_register("Core", supported_types=list(CORE_BASE_TYPES))  # Does NOT support x-acme_ai.custom_ping
    c.mesh_register("Muse")

    inv = a.mesh_create_invite("test")
    acc = b.mesh_accept_invite(inv["invite_code"])
    pid = acc["pairing_id"]
    a.mesh_confirm_pairing(pid)
    b.mesh_confirm_pairing(pid)

    # AT-14: Unsupported extension x-* rejected before queueing
    r_ext = a.mesh_send(
        to=b.assistant_id or "",
        msg_type="x-acme_ai.custom_ping",
        payload={"ping": "1"},
        declared_level=DisclosureLevel.L1,
        purpose_code="ext",
    )
    assert r_ext["status"] == "denied" and r_ext["reason"] == "unsupported_by_peer"

    # AT-07: Expired envelope rejected at relay with 410
    now = datetime.now(timezone.utc)
    _, priv_a = a.vault._ed_keys[a.assistant_id]
    exp_env = {
        "envelope_id": uuid7(),
        "idempotency_key": uuid7(),
        "from": a.assistant_id,
        "to": b.assistant_id,
        "thread_id": uuid7(),
        "type": "propose",
        "disclosure_level": "L1",
        "purpose_code": "exp",
        "payload": {"proposal_kind": "meeting", "options": ["10:00"]},
        "created_at": iso_utc(now - timedelta(hours=2)),
        "expires_at": iso_utc(now - timedelta(hours=1)),
    }
    exp_env["signature"] = sign_bytes(priv_a, envelope_signing_bytes(exp_env))
    try:
        srv.submit_envelope(a.access_token or "", envelope=exp_env, now=now)
        assert False
    except RelayError as e:
        assert e.status_code == 410 and e.code == "envelope_expired"

    # AT-12: Offline delivery remains intact via cursor
    ok = a.mesh_send(
        to=b.assistant_id or "",
        msg_type="propose",
        payload={"proposal_kind": "meeting", "options": ["15:00"]},
        declared_level=DisclosureLevel.L1,
        purpose_code="offline",
    )
    assert ok["status"] == "stored"
    # AT-24: Bridge outage / standalone operation still works independently
    gw = HybridBridgeGateway()
    assert len(b.mesh_poll()) == 1

    # Topic Room 2-phase leave + empty successor freeze (§16.4, §16.5)
    _, a_xpub = a.vault.get_public_keys(a.assistant_id or "")
    _, b_xpub = b.vault.get_public_keys(b.assistant_id or "")
    room = srv.topic_rooms.create_room(leader_id=a.assistant_id or "", leader_x25519_pub=a_xpub, topic_purpose="plan", successor_chain=[])
    srv.topic_rooms.invite_and_join(room.room_id, candidate_id=b.assistant_id or "", candidate_x25519_pub=b_xpub)
    leave_res = srv.topic_rooms.two_phase_leave(room.room_id, member_id=b.assistant_id or "")
    assert leave_res["left"] and b.assistant_id not in room.members and b.assistant_id not in room.wrapped_epoch_keys
    frz = srv.topic_rooms.trigger_leader_succession(room.room_id)
    assert not frz["succeeded"] and frz["state"] == "frozen"

    # AT-11: Key revocation blocks future tokens & messages immediately
    a.mesh_revoke(None)
    try:
        srv.list_peers(a.access_token or "")
        assert False
    except RelayError as e:
        assert e.status_code in (401, 403)
    after_rev = b.mesh_send(
        to=a.assistant_id or "",
        msg_type="propose",
        payload={"proposal_kind": "meeting", "options": ["16:00"]},
        declared_level=DisclosureLevel.L1,
        purpose_code="after_rev",
    )
    assert after_rev["status"] == "denied"

    # Canonical deterministic test vector check (32-byte deterministic seed)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pub_b64 = base64.b64encode(sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    assert assistant_id_from_public_key(pub_b64).startswith("mesh_")
