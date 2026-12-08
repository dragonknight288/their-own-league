"""Unified Assistant App SDK Facade (`AssistantMeshSDK`) for `tol_core`.

Assembles the full host control-plane & sandboxed agent runtime components:
- `HttpRelayTransport` or `InProcessRelayTransport`
- `EncryptedFileKeyVault` or `InMemoryKeyVault`
- `QuarantineInboxStore` (`mesh_inbound` purpose isolation)
- `ApprovalCardManager` (Out-of-Band approval cards & hash binding)
- `DeliveryManager` (3-tier Stream / Pull-after-Push / Poll orchestration)
- `OwnerControlPlane` (privileged UI actions) vs. `AgentMeshToolkit` (LLM tools)
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from tol_core.approval import ApprovalCardManager
from tol_core.client import (
    AdapterError,
    InMemoryKeyVault,
    InProcessRelayTransport,
    KeyVault,
    RelayTransport,
    TolAdapterClient,
)
from tol_core.delivery import DeliveryManager
from tol_core.models import CoordinationMode
from tol_core.storage import EncryptedFileKeyVault, QuarantineInboxStore
from tol_core.tools import AgentMeshToolkit, OwnerControlPlane
from tol_core.transports import HttpRelayTransport


class AssistantMeshSDK:
    """Turnkey SDK facade for Muse, yesMeLord, and 3rd-party assistant platforms."""

    def __init__(
        self,
        transport: RelayTransport,
        *,
        vault: KeyVault | None = None,
        quarantine: QuarantineInboxStore | None = None,
        approvals: ApprovalCardManager | None = None,
        platform_id: str = "tol-core",
        adapter_version: str = "1.0.0",
        receive_mode: CoordinationMode = CoordinationMode.POLL,
        poll_interval_seconds: int = 600,
    ) -> None:
        self.transport = transport
        self.vault: KeyVault = vault or InMemoryKeyVault()
        self.quarantine = quarantine or QuarantineInboxStore()
        self.approvals = approvals or ApprovalCardManager()

        self.client = TolAdapterClient(
            transport=self.transport,
            vault=self.vault,
            platform_id=platform_id,
            adapter_version=adapter_version,
            receive_mode=receive_mode,
            poll_interval_seconds=poll_interval_seconds,
            quarantine_store=self.quarantine,
            approval_manager=self.approvals,
        )
        self.delivery = DeliveryManager(
            self.client,
            mode=receive_mode,
            poll_interval_seconds=poll_interval_seconds,
        )
        self.control_plane = OwnerControlPlane(
            self.client,
            delivery=self.delivery,
            approvals=self.approvals,
        )
        self.agent_tools = AgentMeshToolkit(
            self.client,
            quarantine=self.quarantine,
        )

    @classmethod
    def from_http(
        cls,
        base_url: str = "http://localhost:8443",
        *,
        platform_id: str = "tol-core",
        adapter_version: str = "1.0.0",
        vault: KeyVault | None = None,
        quarantine_db_path: str | Path | None = None,
        receive_mode: CoordinationMode = CoordinationMode.POLL,
        poll_interval_seconds: int = 600,
        client: Any = None,
        retry_delays_seconds: tuple[float, ...] = HttpRelayTransport.DEFAULT_RETRY_DELAYS,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> AssistantMeshSDK:
        transport = HttpRelayTransport(
            base_url=base_url,
            client=client,
            retry_delays_seconds=retry_delays_seconds,
            sleep_fn=sleep_fn,
        )
        quarantine = QuarantineInboxStore(quarantine_db_path)
        return cls(
            transport,
            vault=vault,
            quarantine=quarantine,
            platform_id=platform_id,
            adapter_version=adapter_version,
            receive_mode=receive_mode,
            poll_interval_seconds=poll_interval_seconds,
        )

    @classmethod
    def from_in_process(
        cls,
        relay_service: Any,
        *,
        platform_id: str = "tol-core",
        adapter_version: str = "1.0.0",
        vault: KeyVault | None = None,
        quarantine_db_path: str | Path | None = None,
        receive_mode: CoordinationMode = CoordinationMode.POLL,
        poll_interval_seconds: int = 600,
    ) -> AssistantMeshSDK:
        transport = InProcessRelayTransport(relay_service)
        quarantine = QuarantineInboxStore(quarantine_db_path)
        return cls(
            transport,
            vault=vault,
            quarantine=quarantine,
            platform_id=platform_id,
            adapter_version=adapter_version,
            receive_mode=receive_mode,
            poll_interval_seconds=poll_interval_seconds,
        )

    @classmethod
    def from_encrypted_vault(
        cls,
        vault_path: str | Path,
        passphrase: str,
        *,
        base_url: str | None = None,
        relay_service: Any | None = None,
        client: Any = None,
        platform_id: str = "tol-core",
        adapter_version: str = "1.0.0",
        quarantine_db_path: str | Path | None = None,
        receive_mode: CoordinationMode = CoordinationMode.POLL,
        poll_interval_seconds: int = 600,
        retry_delays_seconds: tuple[float, ...] = HttpRelayTransport.DEFAULT_RETRY_DELAYS,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> AssistantMeshSDK:
        vault = EncryptedFileKeyVault(vault_path, passphrase)
        if relay_service is not None:
            transport: RelayTransport = InProcessRelayTransport(relay_service)
        elif base_url is not None or client is not None:
            transport = HttpRelayTransport(
                base_url=base_url or "http://testserver",
                client=client,
                retry_delays_seconds=retry_delays_seconds,
                sleep_fn=sleep_fn,
            )
        else:
            raise AdapterError("missing_relay_endpoint", "Provide base_url, client, or relay_service")
        quarantine = QuarantineInboxStore(quarantine_db_path)
        return cls(
            transport,
            vault=vault,
            quarantine=quarantine,
            platform_id=platform_id,
            adapter_version=adapter_version,
            receive_mode=receive_mode,
            poll_interval_seconds=poll_interval_seconds,
        )

    def close(self) -> None:
        self.quarantine.close()
        close_fn = getattr(self.transport, "close", None)
        if close_fn is not None:
            close_fn()

    def __enter__(self) -> AssistantMeshSDK:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
