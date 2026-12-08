"""Encrypted Local KeyVault & Purpose-Isolated Quarantine Storage (`tol_core`).

Implements:
- `EncryptedFileKeyVault`: Non-exportable Ed25519/X25519 local key vault protected
  with PBKDF2-HMAC-SHA256 (200,000 iterations) + AES-256-GCM (§5.1, §7.2),
  including 90-day rotation with a configurable 24-hour key overlap window.
- `QuarantineInboxStore`: `mesh_inbound` table isolating untrusted peer envelopes
  by `(pairing_id, thread_id, purpose_code)` and suppressing prompt-injected
  items from LLM context retrieval (§7.5, P-7, P-8).
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from tol_core.client import AdapterError, KeyVault
from tol_core.crypto import (
    b64d,
    b64e,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    open_e2e_payload,
    sign_bytes,
    uuid7,
)
from tol_core.models import iso_utc

PBKDF2_ITERATIONS = 200_000


class EncryptedFileKeyVault(KeyVault):
    """Disk-persisted encrypted `KeyVault` using PBKDF2-HMAC-SHA256 + AES-256-GCM."""

    def __init__(self, vault_path: str | Path, passphrase: str) -> None:
        if not passphrase or not passphrase.strip():
            raise AdapterError("empty_vault_passphrase", "Vault passphrase must not be empty")
        self.path = Path(vault_path)
        self._passphrase = passphrase.encode("utf-8")
        self._records: dict[str, dict[str, Any]] = {}
        if self.path.exists():
            self._load()

    @staticmethod
    def _derive_key(passphrase: bytes, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
        )
        return kdf.derive(passphrase)

    def _load(self) -> None:
        try:
            blob = json.loads(self.path.read_text(encoding="utf-8"))
            salt = b64d(blob["salt"])
            nonce = b64d(blob["nonce"])
            ct = b64d(blob["ciphertext"])
            iterations = int(blob.get("iterations", PBKDF2_ITERATIONS))
            key = self._derive_key(self._passphrase, salt, iterations)
            pt = AESGCM(key).decrypt(nonce, ct, b"tol-keyvault-v1")
            data = json.loads(pt.decode("utf-8"))
            self._records = dict(data.get("identities", {}))
        except (InvalidTag, ValueError, KeyError, json.JSONDecodeError) as exc:
            raise AdapterError("invalid_vault_passphrase", "Failed to decrypt encrypted key vault") from exc

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = self._derive_key(self._passphrase, salt, PBKDF2_ITERATIONS)
        payload = json.dumps({"version": 1, "identities": self._records}, sort_keys=True).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, payload, b"tol-keyvault-v1")
        envelope = {
            "kdf": "PBKDF2-HMAC-SHA256",
            "iterations": PBKDF2_ITERATIONS,
            "alg": "AES-256-GCM",
            "salt": b64e(salt),
            "nonce": b64e(nonce),
            "ciphertext": b64e(ct),
        }
        tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.path)

    @staticmethod
    def _purge_expired_overlap(rec: dict[str, Any], now: datetime) -> bool:
        prev_list: list[dict[str, Any]] = rec.get("previous_keys", [])
        kept: list[dict[str, Any]] = []
        changed = False
        for entry in prev_list:
            valid_until = datetime.fromisoformat(entry["valid_until"])
            if valid_until.tzinfo is None:
                valid_until = valid_until.replace(tzinfo=timezone.utc)
            if now < valid_until:
                kept.append(entry)
            else:
                changed = True
        if changed:
            rec["previous_keys"] = kept
        return changed

    def store_identity(self, assistant_id: str, ed_pub: str, ed_priv: str, x_pub: str, x_priv: str) -> None:
        self._records[assistant_id] = {
            "ed_pub": ed_pub,
            "ed_priv": ed_priv,
            "x_pub": x_pub,
            "x_priv": x_priv,
            "rotated_at": iso_utc(),
            "previous_keys": [],
        }
        self._save()

    def get_public_keys(self, assistant_id: str) -> tuple[str, str]:
        rec = self._records.get(assistant_id)
        if rec is None:
            raise AdapterError("key_not_found")
        return str(rec["ed_pub"]), str(rec["x_pub"])

    def get_active_and_overlap_ed25519_public_keys(
        self, assistant_id: str, *, now: datetime | None = None
    ) -> list[str]:
        """Return active Ed25519 public key plus any non-expired overlap keys (§7.2)."""
        rec = self._records.get(assistant_id)
        if rec is None:
            raise AdapterError("key_not_found")
        ts = now or datetime.now(timezone.utc)
        if self._purge_expired_overlap(rec, ts):
            self._save()
        keys = [str(rec["ed_pub"])]
        for prev in rec.get("previous_keys", []):
            keys.append(str(prev["ed_pub"]))
        return keys

    def sign_ed25519(self, assistant_id: str, data: bytes) -> str:
        rec = self._records.get(assistant_id)
        if rec is None:
            raise AdapterError("key_revoked_or_missing")
        return sign_bytes(str(rec["ed_priv"]), data)

    def decrypt_x25519(
        self,
        assistant_id: str,
        sealed: dict[str, str],
        aad: bytes = b"",
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        rec = self._records.get(assistant_id)
        if rec is None:
            raise AdapterError("x25519_key_missing")
        ts = now or datetime.now(timezone.utc)
        if self._purge_expired_overlap(rec, ts):
            self._save()

        try:
            return open_e2e_payload(sealed, str(rec["x_priv"]), aad=aad)
        except Exception:
            for prev in rec.get("previous_keys", []):
                try:
                    return open_e2e_payload(sealed, str(prev["x_priv"]), aad=aad)
                except Exception:
                    continue
            raise

    def rotate_keys(
        self,
        assistant_id: str,
        overlap_hours: int = 24,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Rotate Ed25519 & X25519 keypairs while preserving previous keys for `overlap_hours` (§7.2)."""
        rec = self._records.get(assistant_id)
        if rec is None:
            raise AdapterError("key_not_found")
        ts = now or datetime.now(timezone.utc)
        self._purge_expired_overlap(rec, ts)

        valid_until = ts + timedelta(hours=overlap_hours)
        overlap_entry = {
            "ed_pub": rec["ed_pub"],
            "ed_priv": rec["ed_priv"],
            "x_pub": rec["x_pub"],
            "x_priv": rec["x_priv"],
            "valid_until": iso_utc(valid_until),
        }
        new_ed_pub, new_ed_priv = generate_ed25519_keypair()
        new_x_pub, new_x_priv = generate_x25519_keypair()

        prev_keys = list(rec.get("previous_keys", []))
        if overlap_hours > 0:
            prev_keys.append(overlap_entry)

        self._records[assistant_id] = {
            "ed_pub": new_ed_pub,
            "ed_priv": new_ed_priv,
            "x_pub": new_x_pub,
            "x_priv": new_x_priv,
            "rotated_at": iso_utc(ts),
            "previous_keys": prev_keys,
        }
        self._save()
        return {
            "assistant_id": assistant_id,
            "ed25519_public_key": new_ed_pub,
            "x25519_public_key": new_x_pub,
            "previous_ed25519_public_key": overlap_entry["ed_pub"],
            "overlap_until": iso_utc(valid_until),
        }

    def revoke_identity(self, assistant_id: str) -> None:
        if assistant_id in self._records:
            self._records.pop(assistant_id, None)
            self._save()


class QuarantineInboxStore:
    """Purpose-isolated `mesh_inbound` quarantine storage (§7.5, P-7 Purpose Binding).

    Enforces:
    1. All inbound items are tagged `untrusted_data=True`.
    2. Queries require both `(pairing_id, purpose_code)` so context from one
       coordination purpose (e.g. calendar scheduling) never leaks into another.
    3. Prompt-injection flagged records (`injection_flagged=True`) are excluded by
       default from `query_for_context()`.
    """

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else None
        self._mem_conn: sqlite3.Connection | None = None
        if self.db_path is None:
            self._mem_conn = sqlite3.connect(":memory:")
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self._mem_conn is not None:
            return self._mem_conn
        return sqlite3.connect(str(self.db_path))

    def _close_if_file(self, conn: sqlite3.Connection) -> None:
        if self._mem_conn is None:
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mesh_inbound (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    pairing_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    purpose_code TEXT NOT NULL,
                    envelope_id TEXT NOT NULL,
                    injection_flagged INTEGER NOT NULL DEFAULT 0,
                    untrusted_data INTEGER NOT NULL DEFAULT 1,
                    record_json TEXT NOT NULL,
                    stored_at TEXT NOT NULL,
                    UNIQUE(pairing_id, envelope_id)
                )
                """
            )
            conn.commit()
        finally:
            self._close_if_file(conn)

    def put(self, pairing_id: str, thread_id: str, purpose_code: str, item: dict[str, Any]) -> None:
        env = item.get("envelope", {}) if isinstance(item.get("envelope"), dict) else {}
        envelope_id = str(env.get("envelope_id") or item.get("envelope_id") or uuid7())
        flagged = 1 if item.get("injection_flagged") else 0
        stored_item = {
            **item,
            "pairing_id": pairing_id,
            "thread_id": thread_id,
            "purpose_code": purpose_code,
            "untrusted_data": True,
            "injection_flagged": bool(flagged),
        }
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO mesh_inbound
                (pairing_id, thread_id, purpose_code, envelope_id, injection_flagged, untrusted_data, record_json, stored_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    pairing_id,
                    thread_id,
                    purpose_code,
                    envelope_id,
                    flagged,
                    json.dumps(stored_item, ensure_ascii=False),
                    iso_utc(),
                ),
            )
            conn.commit()
        finally:
            self._close_if_file(conn)

    def query_for_context(
        self,
        pairing_id: str,
        purpose_code: str,
        *,
        include_flagged: bool = False,
    ) -> list[dict[str, Any]]:
        """Retrieve quarantined records strictly scoped to `(pairing_id, purpose_code)`."""
        conn = self._connect()
        try:
            if include_flagged:
                cur = conn.execute(
                    """
                    SELECT record_json FROM mesh_inbound
                    WHERE pairing_id = ? AND purpose_code = ?
                    ORDER BY seq ASC
                    """,
                    (pairing_id, purpose_code),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT record_json FROM mesh_inbound
                    WHERE pairing_id = ? AND purpose_code = ? AND injection_flagged = 0
                    ORDER BY seq ASC
                    """,
                    (pairing_id, purpose_code),
                )
            return [json.loads(row[0]) for row in cur.fetchall()]
        finally:
            self._close_if_file(conn)

    def query_flagged(self, pairing_id: str | None = None) -> list[dict[str, Any]]:
        """Inspect records quarantined for prompt-injection triggers (for owner reporting)."""
        conn = self._connect()
        try:
            if pairing_id is not None:
                cur = conn.execute(
                    """
                    SELECT record_json FROM mesh_inbound
                    WHERE pairing_id = ? AND injection_flagged = 1
                    ORDER BY seq ASC
                    """,
                    (pairing_id,),
                )
            else:
                cur = conn.execute(
                    "SELECT record_json FROM mesh_inbound WHERE injection_flagged = 1 ORDER BY seq ASC"
                )
            return [json.loads(row[0]) for row in cur.fetchall()]
        finally:
            self._close_if_file(conn)

    def close(self) -> None:
        if self._mem_conn is not None:
            self._mem_conn.close()
            self._mem_conn = None
