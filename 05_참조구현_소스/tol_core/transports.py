"""HTTP/REST Relay Transport implementing League Open API `/v1/*` bindings (`tol_core`).

Implements Design v1.0:
- §5.6 Relay unavailability exponential backoff (`1m -> 5m -> 30m -> 2h`, up to 24h)
  preserving the exact same `idempotency_key` across retries.
- §7.4 Rolling 24h rate-limit (`429`) error extraction (`next_available_at`, `send_id`)
  without automatic queueing of rejected envelopes.
"""

from __future__ import annotations

import time
from typing import Any, Callable

import httpx

from tol_core.client import AdapterError


class RateLimitExceededError(AdapterError):
    """Raised when the relay rejects a request with HTTP 429 (§7.4)."""

    def __init__(
        self,
        *,
        next_available_at: str | None = None,
        send_id: str | None = None,
        scope: str | None = None,
        message: str = "",
    ) -> None:
        super().__init__("rate_limit_exceeded", message or scope or "rate_limit_exceeded")
        self.next_available_at = next_available_at
        self.send_id = send_id
        self.scope = scope


class HttpRelayTransport:
    """HTTP transport binding `tol_core.client.RelayTransport` to League Open API `/v1/*`."""

    DEFAULT_RETRY_DELAYS: tuple[float, ...] = (60.0, 300.0, 1800.0, 7200.0)

    def __init__(
        self,
        base_url: str = "http://localhost:8443",
        *,
        client: httpx.Client | Any = None,
        timeout: float = 15.0,
        retry_delays_seconds: tuple[float, ...] = DEFAULT_RETRY_DELAYS,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._owns_client = client is None
        self._http = client or httpx.Client(base_url=self.base_url, timeout=timeout)
        self.retry_delays_seconds = tuple(retry_delays_seconds)
        self._sleep = sleep_fn

    def close(self) -> None:
        if self._owns_client and hasattr(self._http, "close"):
            self._http.close()

    def __enter__(self) -> HttpRelayTransport:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @staticmethod
    def _headers(token: str | None = None) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"} if token else {}

    @staticmethod
    def _extract_detail(resp: Any) -> Any:
        try:
            body = resp.json()
            if isinstance(body, dict) and "detail" in body:
                return body["detail"]
            return body
        except Exception:
            return getattr(resp, "text", "")

    def _raise_for_client_error(self, resp: Any) -> None:
        detail = self._extract_detail(resp)
        if resp.status_code == 429:
            if isinstance(detail, dict):
                raise RateLimitExceededError(
                    next_available_at=detail.get("next_available_at"),
                    send_id=detail.get("send_id"),
                    scope=detail.get("code"),
                    message=str(detail.get("code") or "rate_limit_exceeded"),
                )
            raise RateLimitExceededError(message=str(detail or "rate_limit_exceeded"))

        if isinstance(detail, dict):
            code = str(detail.get("code") or f"http_{resp.status_code}")
            msg = str(detail.get("message") or detail)
        elif detail:
            code = str(detail)
            msg = str(detail)
        else:
            code = f"http_{resp.status_code}"
            msg = code
        raise AdapterError(code, msg)

    def _req(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json: Any = None,
        params: dict[str, Any] | None = None,
        retry_on_5xx: bool = False,
    ) -> Any:
        headers = self._headers(token)
        max_attempts = (1 + len(self.retry_delays_seconds)) if retry_on_5xx else 1

        for attempt in range(max_attempts):
            try:
                resp = self._http.request(method, path, headers=headers, json=json, params=params)
            except httpx.TransportError as exc:
                if not retry_on_5xx or attempt >= len(self.retry_delays_seconds):
                    raise AdapterError("relay_unavailable_24h_exceeded", str(exc)) from exc
                self._sleep(self.retry_delays_seconds[attempt])
                continue

            if 500 <= resp.status_code < 600:
                if not retry_on_5xx or attempt >= len(self.retry_delays_seconds):
                    raise AdapterError("relay_unavailable_24h_exceeded", f"HTTP {resp.status_code}")
                self._sleep(self.retry_delays_seconds[attempt])
                continue

            if resp.status_code >= 400:
                self._raise_for_client_error(resp)

            return resp.json()

        raise AdapterError("relay_unavailable_24h_exceeded")

    # --- RelayTransport Protocol Methods ---

    def post_register(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/v1/assistants", json=body)

    def post_verify_challenge(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/v1/assistants/verify", json=body)

    def post_create_invite(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/v1/invites", token=token, json=body)

    def post_accept_invite(self, token: str, code: str) -> dict[str, Any]:
        return self._req("POST", f"/v1/invites/{code}/accept", token=token)

    def post_confirm_pairing(self, token: str, pairing_id: str) -> dict[str, Any]:
        return self._req("POST", f"/v1/pairings/{pairing_id}/confirm", token=token)

    def get_peers(self, token: str) -> list[dict[str, Any]]:
        return self._req("GET", "/v1/peers", token=token, retry_on_5xx=True)

    def put_policy(self, token: str, pairing_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("PUT", f"/v1/pairings/{pairing_id}/policy", token=token, json=body)

    def post_send_envelope(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        """Submit signed envelope with idempotency_key preserved across 5xx retries (§5.6)."""
        return self._req("POST", "/v1/envelopes", token=token, json=body, retry_on_5xx=True)

    def get_inbox(self, token: str, cursor: int) -> dict[str, Any]:
        return self._req("GET", "/v1/inbox", token=token, params={"cursor": cursor}, retry_on_5xx=True)

    def get_thread(self, token: str, thread_id: str) -> dict[str, Any]:
        return self._req("GET", f"/v1/threads/{thread_id}", token=token, retry_on_5xx=True)

    def post_revoke_pairing(self, token: str, pairing_id: str, reason: str = "") -> dict[str, Any]:
        return self._req("POST", f"/v1/pairings/{pairing_id}/revoke", token=token, params={"reason": reason})

    def post_revoke_key(self, token: str) -> dict[str, Any]:
        return self._req("POST", "/v1/assistants/revoke", token=token)

    def get_capabilities(self, token: str, target_assistant_id: str) -> dict[str, Any]:
        return self._req("GET", f"/v1/capabilities/{target_assistant_id}", token=token, retry_on_5xx=True)

    # --- League Open API Extension Helpers ---

    def post_register_platform(self, platform_id: str, name: str, initial_hourly_limit: int = 50) -> dict[str, Any]:
        return self._req(
            "POST",
            "/v1/platforms",
            json={"platform_id": platform_id, "name": name, "initial_hourly_limit": initial_hourly_limit},
        )

    def get_audit(self, token: str, scope: str = "me") -> list[dict[str, Any]]:
        return self._req("GET", "/v1/audit", token=token, params={"scope": scope}, retry_on_5xx=True)

    def post_rotate_key(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/v1/assistants/rotate", token=token, json=body)

    def post_create_room(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/v1/rooms", token=token, json=body)

    def get_rooms(self, token: str) -> list[dict[str, Any]]:
        return self._req("GET", "/v1/rooms", token=token, retry_on_5xx=True)

    def get_room(self, token: str, room_id: str) -> dict[str, Any]:
        return self._req("GET", f"/v1/rooms/{room_id}", token=token, retry_on_5xx=True)

    def post_join_room(self, token: str, room_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", f"/v1/rooms/{room_id}/join", token=token, json=body)

    def post_room_message(self, token: str, room_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("POST", f"/v1/rooms/{room_id}/messages", token=token, json=body)

    def put_room_ceiling(self, token: str, room_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._req("PUT", f"/v1/rooms/{room_id}/ceiling", token=token, json=body)

    def post_room_leave(self, token: str, room_id: str) -> dict[str, Any]:
        return self._req("POST", f"/v1/rooms/{room_id}/leave", token=token)

    def post_room_succession(self, token: str, room_id: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._req("POST", f"/v1/rooms/{room_id}/succession", token=token, json=body or {})

