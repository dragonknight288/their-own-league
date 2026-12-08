"""FastAPI League Open API Server (`tol_relay/app.py`, Design `§8.2`, OpenAPI 3.1)."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from tol_core.models import DisclosureLevel, TwinState
from tol_relay.service import RelayError, RelayService


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing_bearer_token")
    return authorization.split(" ", 1)[1].strip()


class RegisterReq(BaseModel):
    public_key: str
    display_name: str
    platform_id: str = "tol-core"
    adapter_version: str = "1.0.0"
    domain_id: str = "personal"
    x25519_public_key: str = ""
    capability: dict[str, Any] | None = None
    actor_type: str | None = None
    organization_id: str | None = None
    service_id: str | None = None
    supervisor_assistant_id: str | None = None
    personality: dict[str, Any] | None = None


class VerifyReq(BaseModel):
    assistant_id: str
    nonce: str
    signature: str


class InviteReq(BaseModel):
    note: str = ""
    initial_policy: dict[str, Any] | None = None
    owner_override: bool = False


class PolicyReq(BaseModel):
    allowed_types: list[str] | None = None
    auto_max_level: int | None = None
    hourly_limit: int | None = None
    daily_limit: int | None = None
    peer_consented: bool = False


class SubmitEnvelopeReq(BaseModel):
    envelope: dict[str, Any]
    approval_record: dict[str, Any] | None = None


class PlatformReq(BaseModel):
    platform_id: str
    name: str
    initial_hourly_limit: int = 50


class RoomCreateReq(BaseModel):
    topic_purpose: str
    leader_ceiling: int = 1
    successor_chain: list[str] = []


class RoomJoinReq(BaseModel):
    candidate_id: str
    candidate_x25519_pub: str
    member_ceiling: int = 1
    owner_approved: bool = True


class RotateKeyReq(BaseModel):
    new_public_key: str
    new_x25519_public_key: str = ""
    overlap_until: str
    nonce: str
    old_signature: str
    new_signature: str


class RoomMessageReq(BaseModel):
    payload: dict[str, Any]
    declared_level: int = 1
    claimed_policy_hash: str
    by_owner: bool = True
    expected_prev_head: str | None = None


class RoomCeilingReq(BaseModel):
    member_id: str | None = None
    new_ceiling: int
    unanimous_consent: bool = False


class RoomSuccessionReq(BaseModel):
    responses: dict[int, bool] | None = None


class RoomNominateReq(BaseModel):
    nominee_id: str


class RoomPinReq(BaseModel):
    envelope_id: str


class RoomSpeakingOrderReq(BaseModel):
    order: list[str]


class WhisperReq(BaseModel):
    recipient_id: str
    body: str


class WhisperReportReq(BaseModel):
    reason: str


class WhisperOpenReq(BaseModel):
    host_approved: bool = False
    leader_approved: bool = False
    relay_approved: bool = False
    leader_x25519_priv: str = ""
    host_x25519_priv: str | None = None
    relay_x25519_priv: str | None = None


class TwinCreateReq(BaseModel):
    real_event_id: str
    title_public: str
    scheduled_at: str
    place_general: str
    paired_peers: list[str] = []


class TwinJoinReq(BaseModel):
    assistant_id: str | None = None
    expected_prev_head: str | None = None


class TwinTransitionReq(BaseModel):
    new_state: TwinState
    expected_prev_head: str | None = None
    owner_confirmed: bool = True


class TwinInteractionReq(BaseModel):
    content: str
    attendance_mode: str = "twin_persona"
    role: str = "attendee"
    owner_approved: bool = True
    expected_prev_head: str | None = None


class TwinCheckinConfirmReq(BaseModel):
    assistant_id: str
    host_confirmed: bool = True
    expected_prev_head: str | None = None


class TwinFloorRelayReq(BaseModel):
    content: str
    declared_level: int = 1
    owner_approved: bool = False


class TwinSyncReq(BaseModel):
    reported_real_state: TwinState
    host_confirmed: bool = False
    expected_prev_head: str | None = None


def create_app(relay: RelayService | None = None) -> FastAPI:
    srv = relay or RelayService()
    app = FastAPI(
        title="Their Own League — League Open API",
        version="1.0.0",
        description="Neutral Relay Server & Open Extension API for Consent-Based Assistant Mesh Networks",
    )
    app.state.relay = srv

    def _call(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except RelayError as e:
            detail: Any = {"code": e.code, **e.extra} if e.extra else e.code
            raise HTTPException(status_code=e.status_code, detail=detail) from None

    def _checked(res: dict[str, Any], ok_key: str) -> dict[str, Any]:
        if not res.get(ok_key, False) and "status_code" in res:
            raise HTTPException(status_code=int(res["status_code"]), detail=res)
        return res

    @app.get("/healthz")
    def get_healthz():
        return {
            "status": "ok",
            "persistence": "sqlite" if srv.store is not None else "memory",
            "assistants": len(srv.assistants),
            "rooms": len(srv.topic_rooms.rooms),
            "twins": len(srv.event_twins.twins),
        }

    @app.post("/v1/assistants")
    def post_assistants(req: RegisterReq):
        return _call(srv.start_registration, **req.model_dump())

    @app.post("/v1/assistants/verify")
    def post_assistants_verify(req: VerifyReq):
        return _call(srv.verify_registration, **req.model_dump())

    @app.post("/v1/assistants/rotate")
    def post_assistants_rotate(req: RotateKeyReq, authorization: str | None = Header(default=None)):
        return _call(srv.rotate_assistant_key, _bearer(authorization), **req.model_dump())

    @app.post("/v1/assistants/revoke")
    def post_assistants_revoke(authorization: str | None = Header(default=None)):
        return _call(srv.revoke_assistant_key, _bearer(authorization))

    @app.post("/v1/invites")
    def post_invites(req: InviteReq, authorization: str | None = Header(default=None)):
        return _call(srv.create_invite, _bearer(authorization), **req.model_dump())

    @app.post("/v1/invites/{code}/accept")
    def post_accept_invite(code: str, authorization: str | None = Header(default=None)):
        return _call(srv.accept_invite, _bearer(authorization), code)

    @app.post("/v1/pairings/{pairing_id}/confirm")
    def post_confirm_pairing(pairing_id: str, authorization: str | None = Header(default=None)):
        return _call(srv.confirm_pairing, _bearer(authorization), pairing_id)

    @app.get("/v1/peers")
    def get_peers(authorization: str | None = Header(default=None)):
        return _call(srv.list_peers, _bearer(authorization))

    @app.put("/v1/pairings/{pairing_id}/policy")
    def put_policy(pairing_id: str, req: PolicyReq, authorization: str | None = Header(default=None)):
        return _call(srv.set_policy, _bearer(authorization), pairing_id, **req.model_dump())

    @app.post("/v1/pairings/{pairing_id}/revoke")
    def post_revoke_pairing(pairing_id: str, reason: str = "owner_revoked", authorization: str | None = Header(default=None)):
        return _call(srv.revoke_pairing, _bearer(authorization), pairing_id, reason=reason)

    @app.post("/v1/envelopes")
    def post_envelopes(req: SubmitEnvelopeReq, authorization: str | None = Header(default=None)):
        return _call(srv.submit_envelope, _bearer(authorization), **req.model_dump())

    @app.get("/v1/inbox")
    def get_inbox(cursor: int = Query(default=0), authorization: str | None = Header(default=None)):
        return _call(srv.poll_inbox, _bearer(authorization), cursor=cursor)

    @app.get("/v1/threads/{thread_id}")
    def get_thread(thread_id: str, authorization: str | None = Header(default=None)):
        return _call(srv.get_thread, _bearer(authorization), thread_id)

    @app.get("/v1/audit")
    def get_audit(scope: str = Query(default="me"), authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        return [e.__dict__ for e in srv.audit.query_for_actor(rec.assistant_id)]

    @app.post("/v1/platforms")
    def post_platforms(req: PlatformReq):
        return _call(srv.register_platform, **req.model_dump())

    @app.get("/v1/platforms")
    def get_platforms():
        return list(srv.platforms.values())

    @app.get("/v1/capabilities/{assistant_id}")
    def get_capabilities(assistant_id: str):
        return _call(srv.get_capabilities, assistant_id)

    @app.get("/v1/directory/{domain_id}")
    def get_domain_directory(domain_id: str, actor_type: str | None = Query(default=None)):
        return srv.list_domain_directory(domain_id, actor_type=actor_type)

    @app.post("/v1/rooms")
    def post_rooms(req: RoomCreateReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        room = srv.topic_rooms.create_room(
            leader_id=rec.assistant_id,
            leader_x25519_pub=rec.x25519_public_key,
            topic_purpose=req.topic_purpose,
            leader_ceiling=DisclosureLevel(req.leader_ceiling),
            successor_chain=req.successor_chain,
        )
        if srv.store is not None:
            srv.store.save_room(room)
        return {"room_id": room.room_id, "genesis_hash": room.genesis_hash, "epoch": room.epoch, "head_hash": room.head_hash}

    @app.get("/v1/rooms")
    def get_rooms(authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        return [
            {
                "room_id": rm.room_id,
                "leader_id": rm.leader_id,
                "moderator_id": rm.moderator_id,
                "state": rm.state.value,
                "epoch": rm.epoch,
                "head_hash": rm.head_hash,
                "member_count": len(rm.members),
            }
            for rm in srv.topic_rooms.rooms.values()
            if rec.assistant_id in rm.members or rm.leader_id == rec.assistant_id
        ]

    @app.get("/v1/rooms/{room_id}")
    def get_room_detail(room_id: str, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        rm = srv.topic_rooms.rooms.get(room_id)
        if rm is None:
            raise HTTPException(status_code=404, detail="room_not_found")
        if rec.assistant_id not in rm.members:
            raise HTTPException(status_code=403, detail="not_room_member")
        return {
            "room_id": rm.room_id,
            "leader_id": rm.leader_id,
            "moderator_id": rm.moderator_id,
            "state": rm.state.value,
            "epoch": rm.epoch,
            "head_hash": rm.head_hash,
            "wrapped_epoch_key": rm.wrapped_epoch_keys.get(rec.assistant_id),
            "entry_policy_hash": rm.members[rec.assistant_id].entry_policy_hash,
            "pinned_messages": list(rm.pinned_messages),
            "speaking_order": list(rm.speaking_order),
            "messages": list(rm.messages),
        }

    @app.post("/v1/rooms/{room_id}/join")
    def post_room_join(room_id: str, req: RoomJoinReq, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        if room_id not in srv.topic_rooms.rooms:
            raise HTTPException(status_code=404, detail="room_not_found")
        res = srv.topic_rooms.invite_and_join(
            room_id,
            candidate_id=req.candidate_id,
            candidate_x25519_pub=req.candidate_x25519_pub,
            member_ceiling=DisclosureLevel(req.member_ceiling),
            owner_approved=req.owner_approved,
        )
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/messages")
    def post_room_message(room_id: str, req: RoomMessageReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        if room_id not in srv.topic_rooms.rooms:
            raise HTTPException(status_code=404, detail="room_not_found")
        res = _checked(
            srv.topic_rooms.post_room_message(
                room_id,
                sender_id=rec.assistant_id,
                payload=req.payload,
                declared_level=DisclosureLevel(req.declared_level),
                claimed_policy_hash=req.claimed_policy_hash,
                by_owner=req.by_owner,
                expected_prev_head=req.expected_prev_head,
            ),
            "accepted",
        )
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.put("/v1/rooms/{room_id}/ceiling")
    def put_room_ceiling(room_id: str, req: RoomCeilingReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        if room_id not in srv.topic_rooms.rooms:
            raise HTTPException(status_code=404, detail="room_not_found")
        res = srv.topic_rooms.update_member_ceiling(
            room_id,
            member_id=req.member_id or rec.assistant_id,
            new_ceiling=DisclosureLevel(req.new_ceiling),
            unanimous_consent=req.unanimous_consent,
        )
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/leave")
    def post_room_leave(room_id: str, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        if room_id not in srv.topic_rooms.rooms:
            raise HTTPException(status_code=404, detail="room_not_found")
        res = srv.topic_rooms.two_phase_leave(room_id, member_id=rec.assistant_id)
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/succession")
    def post_room_succession(room_id: str, req: RoomSuccessionReq, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        if room_id not in srv.topic_rooms.rooms:
            raise HTTPException(status_code=404, detail="room_not_found")
        res = srv.topic_rooms.trigger_leader_succession(room_id, responses=req.responses)
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/moderator/nominate")
    def post_room_mod_nominate(room_id: str, req: RoomNominateReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(srv.topic_rooms.nominate_moderator(room_id, nominator_id=rec.assistant_id, nominee_id=req.nominee_id), "nominated")
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/moderator/accept")
    def post_room_mod_accept(room_id: str, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(srv.topic_rooms.accept_moderator(room_id, nominee_id=rec.assistant_id), "accepted")
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/pins")
    def post_room_pins(room_id: str, req: RoomPinReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(srv.topic_rooms.pin_message(room_id, actor_id=rec.assistant_id, envelope_id=req.envelope_id), "pinned")
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.put("/v1/rooms/{room_id}/speaking-order")
    def put_room_speaking_order(room_id: str, req: RoomSpeakingOrderReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(srv.topic_rooms.set_speaking_order(room_id, actor_id=rec.assistant_id, order=req.order), "updated")
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/whispers")
    def post_room_whisper(room_id: str, req: WhisperReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.topic_rooms.post_whisper(room_id, sender_id=rec.assistant_id, recipient_id=req.recipient_id, body=req.body),
            "accepted",
        )
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/whispers/{sealed_id}/report")
    def post_room_whisper_report(room_id: str, sealed_id: str, req: WhisperReportReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(srv.topic_rooms.report_whisper(room_id, sealed_id=sealed_id, reporter_id=rec.assistant_id, reason=req.reason), "reported")
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.post("/v1/rooms/{room_id}/whispers/{sealed_id}/open")
    def post_room_whisper_open(room_id: str, sealed_id: str, req: WhisperOpenReq, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.topic_rooms.open_whisper_report(
                room_id,
                sealed_id=sealed_id,
                leader_approved=req.leader_approved or req.host_approved,
                relay_approved=req.relay_approved,
                leader_x25519_priv=req.leader_x25519_priv or (req.host_x25519_priv or ""),
                relay_x25519_priv=req.relay_x25519_priv,
            ),
            "opened",
        )
        if srv.store is not None:
            srv.store.save_room(srv.topic_rooms.rooms[room_id])
        return res

    @app.get("/v1/rooms/{room_id}/verify-chain")
    def get_room_verify_chain(room_id: str, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        if room_id not in srv.topic_rooms.rooms:
            raise HTTPException(status_code=404, detail="room_not_found")
        return srv.topic_rooms.verify_event_chain(room_id)

    @app.post("/v1/twins")
    def post_twins(req: TwinCreateReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        twn = srv.event_twins.create_twin(
            real_event_id=req.real_event_id,
            title_public=req.title_public,
            scheduled_at=req.scheduled_at,
            place_general=req.place_general,
            host_assistant_id=rec.assistant_id,
            paired_peers=req.paired_peers,
        )
        if srv.store is not None:
            srv.store.save_twin(twn)
        return {"twin_id": twn.twin_id, "state": twn.state.value, "head_hash": twn.head_hash}

    @app.get("/v1/twins/{twin_id}")
    def get_twin_detail(twin_id: str, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        twn = srv.event_twins.twins.get(twin_id)
        if twn is None:
            raise HTTPException(status_code=404, detail="twin_not_found")
        return {
            "twin_id": twn.twin_id,
            "state": twn.state.value,
            "head_hash": twn.head_hash,
            "host_assistant_id": twn.host_assistant_id,
            "confirmed_attendees": sorted(twn.confirmed_attendees),
            "mismatch_flagged": twn.mismatch_flagged,
            "interactions": twn.interactions,
        }

    @app.post("/v1/twins/{twin_id}/join")
    def post_twin_join(twin_id: str, req: TwinJoinReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(srv.event_twins.join_attendee(twin_id, req.assistant_id or rec.assistant_id, expected_prev_head=req.expected_prev_head), "joined")
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/transition")
    def post_twin_transition(twin_id: str, req: TwinTransitionReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.event_twins.transition_state(
                twin_id,
                new_state=req.new_state,
                actor_id=rec.assistant_id,
                expected_prev_head=req.expected_prev_head,
                owner_confirmed=req.owner_confirmed,
            ),
            "transitioned",
        )
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/interactions")
    def post_twin_interaction(twin_id: str, req: TwinInteractionReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.event_twins.post_interaction(
                twin_id,
                sender_id=rec.assistant_id,
                content=req.content,
                attendance_mode=req.attendance_mode,
                role=req.role,
                owner_approved=req.owner_approved,
                expected_prev_head=req.expected_prev_head,
            ),
            "accepted",
        )
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/checkin/request")
    def post_twin_checkin_request(twin_id: str, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = srv.event_twins.request_onsite_checkin(twin_id, assistant_id=rec.assistant_id)
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/checkin/confirm")
    def post_twin_checkin_confirm(twin_id: str, req: TwinCheckinConfirmReq, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.event_twins.confirm_onsite_checkin(
                twin_id,
                assistant_id=req.assistant_id,
                host_confirmed=req.host_confirmed,
                expected_prev_head=req.expected_prev_head,
            ),
            "confirmed",
        )
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/floor-relay")
    def post_twin_floor_relay(twin_id: str, req: TwinFloorRelayReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = srv.event_twins.relay_to_floor(
            twin_id,
            sender_id=rec.assistant_id,
            content=req.content,
            declared_level=DisclosureLevel(req.declared_level),
            owner_approved=req.owner_approved,
        )
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/sync")
    def post_twin_sync(twin_id: str, req: TwinSyncReq, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.event_twins.sync_reality_feedback(
                twin_id,
                reported_real_state=req.reported_real_state,
                host_confirmed=req.host_confirmed,
                expected_prev_head=req.expected_prev_head,
            ),
            "synchronized",
        )
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/whispers")
    def post_twin_whisper(twin_id: str, req: WhisperReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = srv.event_twins.post_whisper(twin_id, sender_id=rec.assistant_id, recipient_id=req.recipient_id, body=req.body)
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/whispers/{sealed_id}/report")
    def post_twin_whisper_report(twin_id: str, sealed_id: str, req: WhisperReportReq, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        res = srv.event_twins.report_whisper(twin_id, sealed_id=sealed_id, reporter_id=rec.assistant_id, reason=req.reason)
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.post("/v1/twins/{twin_id}/whispers/{sealed_id}/open")
    def post_twin_whisper_open(twin_id: str, sealed_id: str, req: WhisperOpenReq, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        res = _checked(
            srv.event_twins.open_whisper_joint(
                twin_id,
                sealed_id=sealed_id,
                host_approved=req.host_approved or req.leader_approved,
                relay_approved=req.relay_approved,
                host_x25519_priv=req.host_x25519_priv,
                relay_x25519_priv=req.relay_x25519_priv,
            ),
            "opened",
        )
        if srv.store is not None:
            srv.store.save_twin(srv.event_twins.twins[twin_id])
        return res

    @app.get("/v1/twins/{twin_id}/replay")
    def get_twin_replay(twin_id: str, authorization: str | None = Header(default=None)):
        rec = _call(srv._auth, _bearer(authorization))
        return srv.event_twins.replay(twin_id, requester_id=rec.assistant_id)

    @app.get("/v1/twins/{twin_id}/verify-chain")
    def get_twin_verify_chain(twin_id: str, authorization: str | None = Header(default=None)):
        _call(srv._auth, _bearer(authorization))
        return srv.event_twins.verify_event_chain(twin_id)

    @app.websocket("/v1/stream")
    async def ws_stream(websocket: WebSocket, token: str = Query(...)):
        try:
            rec = srv._auth(token)
        except RelayError:
            await websocket.close(code=4401)
            return
        await websocket.accept()
        srv.wakeup_broker.connect_resident(rec.assistant_id, cursor_seq=0)
        try:
            await websocket.send_json({"type": "connected", "assistant_id": rec.assistant_id, "latest_seq": srv.next_seq})
            while True:
                msg = await websocket.receive_json()
                if msg.get("type") == "ping":
                    await websocket.send_json({"type": "pong", "latest_seq": srv.next_seq})
        except WebSocketDisconnect:
            srv.wakeup_broker.disconnect_resident(rec.assistant_id, reason="client_disconnect")

    return app
