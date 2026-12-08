"""Multi-instance `yesMeLord` application testbed harness connected via neutral League Relay.

Spins up genuinely separate `yesMeLord` FastAPI instances (`yml.api.app.create_app`), each with:
- Its own SQLite database file (`yml_{name}.db`)
- Its own distinct Fernet `credential_key`, `jwt_secret`, and `internal_token`
- Its own in-VM Gatekeeper interface (`/vm-api/tools/mesh.*`) and `IPVMManager`
connected only through a shared neutral `league_relay` ASGI server (`relay.db`).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from cryptography.fernet import Fernet
from league_relay.app import create_app as create_league_relay_app
from league_relay.db import RoomEvent, RoomMessage, StoredEnvelope
from league_relay.migrate import upgrade as upgrade_relay_db
from sqlalchemy import select

DEFAULT_YML_SRC = Path(os.environ.get("YML_SERVER_SRC", r"C:\Data\Projects\yesMeLord\server\src"))


def _ensure_yml_on_path() -> None:
    src_str = str(DEFAULT_YML_SRC)
    if not DEFAULT_YML_SRC.exists():
        raise RuntimeError(f"yesMeLord server src directory not found: {src_str}")
    if src_str not in sys.path:
        sys.path.insert(0, src_str)


_ensure_yml_on_path()

from yml.api.app import create_app as create_yml_app  # noqa: E402
from yml.config import Settings as YmlSettings  # noqa: E402
from yml.db import Base as YmlBase  # noqa: E402
from yml.gatekeeper.credentials import Vault as YmlVault  # noqa: E402
from yml.models import LeagueState  # noqa: E402
from yml.vm import LocalVMManager  # noqa: E402


class _TestbedLLM:
    """Minimal async LLM double for separated yesMeLord gateways."""

    async def stream(self, messages: list[dict[str, Any]]):  # pragma: no cover
        yield "Yes, my lord."


class _TestbedVMManager(LocalVMManager):
    """Per-app isolated VM manager handing out distinct sandbox VM IPs."""

    def __init__(self, subnet_third_octet: int = 77) -> None:
        super().__init__()
        self._octet = subnet_third_octet
        self._ips: dict[str, str] = {}

    def ip_of(self, lord_id: str) -> str:
        return self._ips.setdefault(lord_id, f"10.{self._octet}.0.{10 + len(self._ips)}")

    def _status(self, lord_id: str):
        st = super()._status(lord_id)
        st.ip = self.ip_of(lord_id)
        return st


async def _testbed_resolver(host: str, port: int) -> list[str]:  # pragma: no cover
    if host == "api.example.com":
        return ["93.184.216.34"]
    raise OSError("NXDOMAIN")


class FlakyRelayTransport(httpx.AsyncBaseTransport):
    """Wraps the neutral League Relay ASGI transport with injectable HTTP 503 outage."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.fail_envelopes: int = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self.fail_envelopes > 0 and request.url.path == "/v1/envelopes":
            self.fail_envelopes -= 1
            return httpx.Response(503, json={"error": {"code": "relay_unavailable"}})
        return await self.inner.handle_async_request(request)


class YesMeLordAppNode:
    """An isolated `yesMeLord` server instance representing one independent app deployment."""

    def __init__(
        self,
        *,
        name: str,
        db_path: Path,
        relay_http: httpx.AsyncClient,
        subnet_octet: int,
    ) -> None:
        self.name = name
        self.db_path = db_path
        self.credential_key = Fernet.generate_key().decode("ascii")
        self.jwt_secret = f"yml-{name}-jwt-secret-{uuid.uuid4().hex}-0123456789"
        self.internal_token = f"yml-{name}-internal-{uuid.uuid4().hex}"
        self.settings = YmlSettings(
            database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
            jwt_secret=self.jwt_secret,
            dev_mode=True,
            internal_token=self.internal_token,
            credential_key=self.credential_key,
            worker_enabled=False,
            scheduler_enabled=False,
            rate_limit_enabled=False,
        )
        self.app = create_yml_app(
            self.settings,
            llm=_TestbedLLM(),
            vms=_TestbedVMManager(subnet_third_octet=subnet_octet),
            resolver=_testbed_resolver,
            league_relay=relay_http,
        )
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url=f"http://{name}.yml.local",
        )
        self.email: str | None = None
        self.user_id: str | None = None
        self.token: str | None = None
        self.assistant_id: str | None = None
        self.recovery_key: str | None = None

    async def initialize(self) -> None:
        import yml.models  # noqa: F401

        async with self.app.state.db.engine.begin() as conn:
            await conn.run_sync(YmlBase.metadata.drop_all)
            await conn.run_sync(YmlBase.metadata.create_all)

    async def dispose(self) -> None:
        await self.client.aclose()
        await self.app.state.db.dispose()

    @property
    def auth_headers(self) -> dict[str, str]:
        assert self.token, f"Node {self.name} is not logged in"
        return {"Authorization": f"Bearer {self.token}"}

    @property
    def vm_headers(self) -> dict[str, str]:
        assert self.user_id, f"Node {self.name} is not logged in"
        return {"X-Internal-Token": self.internal_token, "X-YML-Lord-Id": self.user_id}

    async def login_and_register(
        self,
        email: str,
        display_name: str,
        *,
        receive_mode: str = "manual",
        poll_minutes: int = 10,
    ) -> dict[str, Any]:
        req_code = await self.client.post("/auth/request-code", json={"email": email})
        assert req_code.status_code == 200, req_code.text
        dev_code = req_code.json()["dev_code"]

        verify = await self.client.post("/auth/verify", json={"email": email, "code": dev_code})
        assert verify.status_code == 200, verify.text
        auth_data = verify.json()
        self.email = email
        self.token = auth_data["token"]
        self.user_id = auth_data["user"]["id"]

        reg = await self.client.post(
            "/league/register",
            headers=self.auth_headers,
            json={"display_name": display_name, "receive_mode": receive_mode, "poll_minutes": poll_minutes},
        )
        assert reg.status_code == 200, reg.text
        reg_data = reg.json()
        self.assistant_id = reg_data["assistant_id"]
        self.recovery_key = reg_data.get("recovery_private_key")
        return reg_data

    # --- Lord Control Plane HTTP API ---

    async def me(self) -> dict[str, Any]:
        r = await self.client.get("/league/me", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def set_receive_mode(self, mode: str, poll_minutes: int | None = None) -> dict[str, Any]:
        r = await self.client.put(
            "/league/receive",
            headers=self.auth_headers,
            json={"mode": mode, "poll_minutes": poll_minutes},
        )
        r.raise_for_status()
        return r.json()

    async def create_invite(
        self,
        note: str = "",
        *,
        schedule_l2: bool = True,
        owner_override: bool = False,
    ) -> dict[str, Any]:
        r = await self.client.post(
            "/league/invites",
            headers=self.auth_headers,
            json={"note": note, "schedule_l2": schedule_l2, "owner_override": owner_override},
        )
        r.raise_for_status()
        return r.json()

    async def accept_invite(self, invite_code: str) -> dict[str, Any]:
        r = await self.client.post(f"/league/invites/{invite_code}/accept", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def confirm_pairing_raw(self, pairing_id: str, code: str | None = None) -> httpx.Response:
        payload = {"code": code} if code is not None else None
        return await self.client.post(
            f"/league/pairings/{pairing_id}/confirm",
            headers=self.auth_headers,
            json=payload,
        )

    async def confirm_pairing(self, pairing_id: str, code: str | None = None) -> dict[str, Any]:
        r = await self.confirm_pairing_raw(pairing_id, code=code)
        r.raise_for_status()
        return r.json()

    async def list_peers(self) -> list[dict[str, Any]]:
        r = await self.client.get("/league/peers", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def set_policy(self, pairing_id: str, **kwargs: Any) -> dict[str, Any]:
        r = await self.client.put(
            f"/league/pairings/{pairing_id}/policy",
            headers=self.auth_headers,
            json=kwargs,
        )
        r.raise_for_status()
        return r.json()

    async def list_proposals(self) -> list[dict[str, Any]]:
        r = await self.client.get("/league/proposals", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def consent_proposal(self, pairing_id: str, proposal_id: str, accept: bool = True) -> dict[str, Any]:
        r = await self.client.post(
            f"/league/pairings/{pairing_id}/proposals/{proposal_id}/consent",
            headers=self.auth_headers,
            json={"accept": accept},
        )
        r.raise_for_status()
        return r.json()

    async def revoke_pairing(self, pairing_id: str) -> dict[str, Any]:
        r = await self.client.post(f"/league/pairings/{pairing_id}/revoke", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def revoke_key(self) -> dict[str, Any]:
        r = await self.client.post("/league/revoke-key", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def poll_now(self) -> dict[str, Any]:
        r = await self.client.post("/league/poll", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def get_thread(self, thread_id: str) -> dict[str, Any]:
        r = await self.client.get(f"/league/threads/{thread_id}", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def abort_thread(self, thread_id: str) -> dict[str, Any]:
        r = await self.client.post(f"/league/threads/{thread_id}/abort", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def resolve_thread(self, thread_id: str, action: str) -> dict[str, Any]:
        r = await self.client.post(
            f"/league/threads/{thread_id}/resolve",
            headers=self.auth_headers,
            json={"action": action},
        )
        r.raise_for_status()
        return r.json()

    async def list_approvals(self, state: str | None = "pending") -> list[dict[str, Any]]:
        params = {"state": state} if state else {}
        r = await self.client.get("/approvals", headers=self.auth_headers, params=params)
        r.raise_for_status()
        return r.json()

    async def get_approval(self, approval_id: str) -> dict[str, Any]:
        r = await self.client.get(f"/approvals/{approval_id}", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def decide_approval(self, approval_id: str, decision: str = "approve") -> dict[str, Any]:
        card = await self.get_approval(approval_id)
        r = await self.client.post(
            f"/approvals/{approval_id}/decide",
            headers=self.auth_headers,
            json={"decision": decision, "subject_hash": card["subject_hash"]},
        )
        r.raise_for_status()
        return r.json()

    async def list_notifications(self) -> list[dict[str, Any]]:
        r = await self.client.get("/notifications", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def list_audit_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        r = await self.client.get("/audit/entries", headers=self.auth_headers, params={"limit": limit})
        r.raise_for_status()
        return r.json()

    # --- Topic Room Control Plane Helpers ---

    async def create_room(
        self,
        topic: str,
        invite: list[str],
        *,
        successors: list[str] | tuple[str, ...] = (),
        max_members: int = 10,
        kind: str = "room",
    ) -> dict[str, Any]:
        r = await self.client.post(
            "/league/rooms",
            headers=self.auth_headers,
            json={
                "topic": topic,
                "invite": invite,
                "successors": list(successors),
                "max_members": max_members,
                "kind": kind,
            },
        )
        r.raise_for_status()
        return r.json()

    async def join_room_raw(self, room_id: str, ceiling: int = 1, accept: bool = True) -> httpx.Response:
        return await self.client.post(
            f"/league/rooms/{room_id}/join",
            headers=self.auth_headers,
            json={"ceiling": ceiling, "accept": accept},
        )

    async def join_room(self, room_id: str, ceiling: int = 1, accept: bool = True) -> dict[str, Any]:
        r = await self.join_room_raw(room_id, ceiling=ceiling, accept=accept)
        r.raise_for_status()
        return r.json()

    async def room_messages(self, room_id: str) -> list[dict[str, Any]]:
        r = await self.client.get(f"/league/rooms/{room_id}/messages", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    async def verify_room(self, room_id: str) -> dict[str, Any]:
        r = await self.client.get(f"/league/rooms/{room_id}/verify", headers=self.auth_headers)
        r.raise_for_status()
        return r.json()

    # --- In-VM Agent Tool Gateway API (`/vm-api/tools/...`) ---

    async def vm_tool(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        r = await self.client.post(
            f"/vm-api/tools/{name}",
            headers=self.vm_headers,
            json={"args": args or {}},
        )
        r.raise_for_status()
        out = r.json()
        return out["result"] if out.get("status") == "ok" else out

    async def agent_send(
        self,
        *,
        to: str,
        msg_type: str,
        payload: dict[str, Any],
        purpose: str = "coordination",
        thread_id: str | None = None,
        in_reply_to: str | None = None,
    ) -> dict[str, Any]:
        return await self.vm_tool(
            "mesh.send",
            {
                "to": to,
                "type": msg_type,
                "payload": payload,
                "purpose": purpose,
                "thread_id": thread_id,
                "in_reply_to": in_reply_to,
            },
        )

    async def agent_poll(self) -> list[dict[str, Any]]:
        return await self.vm_tool("mesh.poll")

    # --- App Tick & Test Simulation Utilities ---

    async def league_tick(self, now: datetime | None = None) -> dict[str, Any]:
        return await self.app.state.league_tick(now=now)

    async def fast_forward_outbound_retry(self, envelope_id: str) -> None:
        vault = YmlVault(self.credential_key)
        async with self.app.state.db.sessionmaker() as s:
            row = await s.get(LeagueState, (self.user_id, "outbound", envelope_id))
            assert row is not None, f"Outbound envelope {envelope_id} not found in node {self.name}"
            rec = json.loads(vault.open(row.value_enc))
            rec["next_attempt_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
            row.value_enc = vault.seal(json.dumps(rec))
            await s.commit()


class DualYesMeLordTestbed:
    """Coordinates multiple physically separated yesMeLord app instances via a neutral relay."""

    def __init__(
        self,
        work_dir: Path | None = None,
        *,
        admin_token: str = "testbed-relay-admin-token",
    ) -> None:
        self._owns_tmpdir = work_dir is None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.work_dir = work_dir
        self.admin_token = admin_token
        self.relay_app: Any = None
        self.relay_transport: FlakyRelayTransport | None = None
        self.relay_http: httpx.AsyncClient | None = None
        self.app_lee: YesMeLordAppNode | None = None
        self.app_minsu: YesMeLordAppNode | None = None
        self.app_jiwoo: YesMeLordAppNode | None = None

    async def __aenter__(self) -> DualYesMeLordTestbed:
        if self.work_dir is None:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="yml_tol_testbed_")
            self.work_dir = Path(self._tmpdir.name)
        else:
            self.work_dir.mkdir(parents=True, exist_ok=True)

        relay_db = (self.work_dir / "relay.db").as_posix()
        self.relay_app = create_league_relay_app(
            f"sqlite+aiosqlite:///{relay_db}",
            admin_token=self.admin_token,
            sweep_seconds=0,
        )
        await upgrade_relay_db(self.relay_app.state.engine)

        self.relay_transport = FlakyRelayTransport(httpx.ASGITransport(app=self.relay_app))
        self.relay_http = httpx.AsyncClient(transport=self.relay_transport, base_url="http://neutral-relay.local")

        self.app_lee = YesMeLordAppNode(
            name="lee_app",
            db_path=self.work_dir / "yml_lee.db",
            relay_http=self.relay_http,
            subnet_octet=77,
        )
        self.app_minsu = YesMeLordAppNode(
            name="minsu_app",
            db_path=self.work_dir / "yml_minsu.db",
            relay_http=self.relay_http,
            subnet_octet=78,
        )
        self.app_jiwoo = YesMeLordAppNode(
            name="jiwoo_app",
            db_path=self.work_dir / "yml_jiwoo.db",
            relay_http=self.relay_http,
            subnet_octet=79,
        )
        for node in (self.app_lee, self.app_minsu, self.app_jiwoo):
            await node.initialize()
        return self

    async def __aexit__(self, *_: Any) -> None:
        for node in (self.app_lee, self.app_minsu, self.app_jiwoo):
            if node is not None:
                await node.dispose()
        if self.relay_http is not None:
            await self.relay_http.aclose()
        if self.relay_app is not None:
            await self.relay_app.state.engine.dispose()
        if self._owns_tmpdir and self._tmpdir is not None:
            self._tmpdir.cleanup()

    async def bootstrap_all(self, *, receive_mode: str = "manual") -> None:
        assert self.app_lee and self.app_minsu and self.app_jiwoo
        await self.app_lee.login_and_register("lee@example.com", "Lee의 비서", receive_mode=receive_mode)
        await self.app_minsu.login_and_register("minsu@example.com", "Minsu의 비서", receive_mode=receive_mode)
        await self.app_jiwoo.login_and_register("jiwoo@example.com", "Jiwoo의 비서", receive_mode=receive_mode)

    async def pair_apps(
        self,
        node_a: YesMeLordAppNode,
        node_b: YesMeLordAppNode,
        *,
        note: str = "peer",
        schedule_l2: bool = True,
        greet: bool = True,
        verify_wrong_sas: bool = False,
    ) -> str:
        inv = await node_a.create_invite(note=note, schedule_l2=schedule_l2)
        acc = await node_b.accept_invite(inv["invite_code"])
        pid = acc["pairing_id"]

        peers_a = await node_a.list_peers()
        peers_b = await node_b.list_peers()
        sas_a = next(p["confirmation_code"] for p in peers_a if p["pairing_id"] == pid)
        sas_b = next(p["confirmation_code"] for p in peers_b if p["pairing_id"] == pid)
        assert len(sas_a) == 6 and sas_a == sas_b

        if verify_wrong_sas:
            wrong = "000000" if sas_a != "000000" else "111111"
            bad = await node_a.confirm_pairing_raw(pid, code=wrong)
            assert bad.status_code == 400 and bad.json()["detail"] == "sas_mismatch"

        await node_a.confirm_pairing(pid, code=sas_a)
        res_b = await node_b.confirm_pairing(pid, code=sas_b)
        assert res_b["status"] == "paired"

        await node_a.list_peers()
        await node_b.list_peers()

        if greet:
            for sender, receiver in ((node_a, node_b), (node_b, node_a)):
                r = await sender.agent_send(
                    to=receiver.assistant_id or "",
                    msg_type="ping",
                    purpose="hello",
                    payload={"nonce": f"greet-{sender.name}"},
                )
                assert r["status"] == "approval_pending" and r["reason"] == "first_message", r
                decided = await sender.decide_approval(r["approval_id"], "approve")
                assert decided["execution"]["status"] == "sent"
                await receiver.agent_poll()

        return pid

    async def relay_stored_envelopes(self, to_assistant_id: str) -> list[StoredEnvelope]:
        assert self.relay_app is not None
        async with self.relay_app.state.sessions() as s:
            stmt = select(StoredEnvelope).where(StoredEnvelope.to_id == to_assistant_id).order_by(StoredEnvelope.seq)
            return list((await s.execute(stmt)).scalars())

    async def relay_room_messages(self, room_id: str) -> list[RoomMessage]:
        assert self.relay_app is not None
        async with self.relay_app.state.sessions() as s:
            stmt = select(RoomMessage).where(RoomMessage.room_id == room_id)
            return list((await s.execute(stmt)).scalars())

    async def relay_room_events(self, room_id: str) -> list[RoomEvent]:
        assert self.relay_app is not None
        async with self.relay_app.state.sessions() as s:
            stmt = select(RoomEvent).where(RoomEvent.room_id == room_id)
            return list((await s.execute(stmt)).scalars())
