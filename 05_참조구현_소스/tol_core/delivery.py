"""3-Tier Hybrid Delivery Manager (`tol_core`).

Implements Design v1.0 & Patent §15:
- Registration Completeness Guard (§3.2): automatic scheduling on registration and
  teardown on full revocation.
- Tier 1 (`STREAM`): persistent `WS /v1/stream` state tracking, automatic fallback
  to cursor polling on disconnect, and gapless cursor catch-up on reconnect.
- Tier 2 (`PUSH_PULL`): bodyless `WakeupSignal` verification (rejecting body-carrying
  signals, suppressing `L3` and `quiet_hours`), triggering authenticated cursor pull.
- Tier 3 (`POLL` / `MANUAL`): 10-minute default polling clamped to `>= 10s` (`<= 6/min`),
  silent empty poll (`notify_owner=False`), and P-18 immediate owner cadence overrides.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tol_core.client import AdapterError
from tol_core.models import CoordinationMode, OwnerInstruction, WakeupRules

if TYPE_CHECKING:
    from tol_core.client import TolAdapterClient

FORBIDDEN_WAKEUP_BODY_FIELDS = frozenset({"payload", "envelope", "e2e_sealed", "ciphertext"})
MIN_POLL_INTERVAL_SECONDS = 10  # Relay limit: <= 6 polls/minute (§7.4)


class DeliveryManager:
    """Orchestrates WebSocket stream, Pull-after-Push wakeup, and owner-controlled polling."""

    def __init__(
        self,
        client: TolAdapterClient,
        *,
        mode: CoordinationMode | None = None,
        poll_interval_seconds: int | None = None,
    ) -> None:
        self.client = client
        self.mode: CoordinationMode = mode or client.receive_mode
        interval = poll_interval_seconds if poll_interval_seconds is not None else client.poll_interval_seconds
        self.poll_interval_seconds: int = max(MIN_POLL_INTERVAL_SECONDS, int(interval))
        self.client.receive_mode = self.mode
        self.client.poll_interval_seconds = self.poll_interval_seconds

        self.scheduler_registered: bool = False
        self.stream_connected: bool = False
        self.fallback_polling: bool = False
        self.last_stream_seq: int = 0
        self.last_disconnect_reason: str | None = None

    def activate_default_schedule(self) -> dict[str, Any]:
        """§3.2: Activate receiving schedule immediately upon successful registration."""
        self.scheduler_registered = True
        return {
            "scheduler_registered": True,
            "mode": self.mode.value,
            "poll_interval_seconds": self.poll_interval_seconds,
        }

    def deactivate_schedule(self) -> dict[str, Any]:
        """Tear down scheduled polling/streaming when keys or all pairings are revoked."""
        self.scheduler_registered = False
        self.stream_connected = False
        self.fallback_polling = False
        return {"scheduler_registered": False}

    # --- Tier 1: Resident Stream + Cursor Catch-up ---

    def on_stream_connected(self, latest_seq: int) -> list[dict[str, Any]]:
        """Transition back to resident stream and pull any missed envelopes via cursor."""
        self.stream_connected = True
        self.fallback_polling = False
        self.last_stream_seq = max(self.last_stream_seq, int(latest_seq))
        if self.client.access_token and self.client.assistant_id:
            return self.client.mesh_poll()
        return []

    def on_stream_disconnected(self, reason: str = "disconnect") -> dict[str, Any]:
        """Fallback seamlessly to cursor polling when resident WebSocket drops."""
        self.stream_connected = False
        self.fallback_polling = True
        self.last_disconnect_reason = reason
        return {
            "stream_connected": False,
            "fallback_polling": True,
            "reason": reason,
            "cursor": self.client.cursor,
        }

    # --- Tier 2: Bodyless Pull-after-Push Wakeup Handler ---

    def handle_wakeup_signal(
        self,
        signal_payload: dict[str, Any],
        *,
        rules: WakeupRules | None = None,
        is_quiet_hours: bool = False,
    ) -> list[dict[str, Any]]:
        """Validate bodyless WakeupSignal and pull verified envelopes from inbox."""
        if any(k in signal_payload and signal_payload[k] is not None for k in FORBIDDEN_WAKEUP_BODY_FIELDS):
            raise AdapterError(
                "wakeup_signal_contains_body_forbidden",
                "Wakeup signals must never carry envelope payload or ciphertext (Claim 37)",
            )

        effective_rules = rules or WakeupRules()
        if is_quiet_hours and effective_rules.quiet_hours_defer:
            return []

        raw_lvl = signal_payload.get("disclosure_level")
        if raw_lvl is not None:
            lvl_str = str(raw_lvl).upper()
            if lvl_str == "L3":
                return []
            if lvl_str.startswith("L") and lvl_str[1:].isdigit():
                if int(lvl_str[1:]) > int(effective_rules.max_signal_level):
                    return []

        return self.client.mesh_poll()

    # --- Tier 3: Periodic / Owner-Commanded Polling ---

    def poll_tick(self) -> dict[str, Any]:
        """Poll inbox silently when empty (`notify_owner=False`) per §5.3."""
        items = self.client.mesh_poll()
        return {
            "envelopes": items,
            "notify_owner": len(items) > 0,
        }

    def apply_owner_cadence(self, instruction: OwnerInstruction) -> dict[str, Any]:
        """Apply P-18 owner cadence / receive mode override immediately."""
        self.client.apply_owner_instruction(instruction)
        self.mode = self.client.receive_mode
        self.poll_interval_seconds = max(MIN_POLL_INTERVAL_SECONDS, int(self.client.poll_interval_seconds))
        self.client.poll_interval_seconds = self.poll_interval_seconds
        return {
            "mode": self.mode.value,
            "poll_interval_seconds": self.poll_interval_seconds,
        }
