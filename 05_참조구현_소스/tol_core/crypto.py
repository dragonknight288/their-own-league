"""Cryptographic primitives for Their Own League (`tol_core`).

Implements:
- RFC 8785 style deterministic Canonical JSON (JCS)
- Ed25519 key generation, assistant_id derivation, challenge signing, and envelope signing
- Order-independent 6-digit SAS confirmation code (+ optional emoji SAS per Patent §17)
- X25519 + HKDF-SHA256 + AES-256-GCM E2E payload encryption (§7.3)
- Topic Room epoch key wrapping & bucket traffic padding (256B, 1KB, 4KB, 16KB) (§16.4, §16.6)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
import uuid
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = "tol/v1"
ROOM_PADDING_BUCKETS = (256, 1024, 4096, 16384)
_SAS_EMOJIS = (
    "🌞", "🌙", "⭐", "🌊", "🔥", "🍀", "🏔️", "🦅",
    "🦊", "🐋", "🐝", "🧭", "🔑", "🛡️", "🕊️", "🔔",
)


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(txt: str) -> bytes:
    return base64.b64decode(txt.encode("ascii"))


def uuid7() -> str:
    """Generate a monotonic time-ordered UUID v7 string (§4.1)."""
    ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand = int.from_bytes(os.urandom(10), "big")
    value = (ms << 80) | (0x7 << 76) | (((rand >> 62) & 0xFFF) << 64) | (0b10 << 62) | (rand & ((1 << 62) - 1))
    return str(uuid.UUID(int=value))


def _normalize_json_value(obj: Any) -> Any:
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            raise ValueError("NaN and Infinity are prohibited in canonical JSON")
        if obj.is_integer():
            return int(obj)
        return obj
    if isinstance(obj, dict):
        return {str(k): _normalize_json_value(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (list, tuple)):
        return [_normalize_json_value(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization with sorted keys and no extraneous whitespace (RFC 8785 profile)."""
    normalized = _normalize_json_value(obj)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def sha256_bytes(data: bytes | str) -> bytes:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).digest()


def sha256_hex(data: bytes | str, *, prefix: bool = True) -> str:
    digest = hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()
    return f"sha256:{digest}" if prefix else digest


def generate_ed25519_keypair() -> tuple[str, str]:
    """Return `(public_key_b64, private_key_b64)` raw 32-byte keys encoded as base64."""
    sk = Ed25519PrivateKey.generate()
    pub_raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_raw = sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return b64e(pub_raw), b64e(priv_raw)


def assistant_id_from_public_key(public_key_b64: str) -> str:
    """Derive `assistant_id = 'mesh_' + first 16 lowercase base32 chars of SHA-256(pubkey)` (§3.1)."""
    fp = hashlib.sha256(b64d(public_key_b64)).digest()
    return "mesh_" + base64.b32encode(fp).decode("ascii").rstrip("=").lower()[:16]


def confirmation_code(*identifiers_or_keys: str, as_emoji: bool = False) -> str:
    """Compute an order-independent SAS confirmation code displayed on both owner terminals (§3.3, Claim 18)."""
    joined = "\n".join(sorted(identifiers_or_keys)).encode("utf-8")
    digest = hashlib.sha256(joined).digest()
    if as_emoji:
        return "".join(_SAS_EMOJIS[b % len(_SAS_EMOJIS)] for b in digest[:4])
    num = int.from_bytes(digest[:4], "big") % 1_000_000
    return f"{num:06d}"


def challenge_signing_bytes(assistant_id: str, nonce: str, spec_version: str = PROTOCOL_VERSION) -> bytes:
    """Canonical challenge string for registration and token rotation proof-of-possession (§3.2, Patent §3)."""
    return f"{spec_version}\n{assistant_id}\n{nonce}".encode("utf-8")


def envelope_signing_bytes(envelope: dict[str, Any], spec_version: str = PROTOCOL_VERSION) -> bytes:
    """Build exact canonical signing pre-image per Design §4.1 and Patent §5 / Claim 17.

    Concatenates with newlines:
      spec_version, envelope_id, from, to, type, thread_id, created_at,
      disclosure_level, expires_at, payload_canonical_sha256_hex
    """
    payload_hash = sha256_hex(canonical_json(envelope.get("payload", {})), prefix=False)
    parts = [
        spec_version,
        str(envelope["envelope_id"]),
        str(envelope["from"]),
        str(envelope["to"]),
        str(envelope["type"]),
        str(envelope["thread_id"]),
        str(envelope["created_at"]),
        str(envelope.get("disclosure_level", "")),
        str(envelope.get("expires_at", "")),
        payload_hash,
    ]
    return "\n".join(parts).encode("utf-8")


def approval_subject_hash(envelope: dict[str, Any]) -> str:
    """Compute the SHA-256 hash over the entire unsigned envelope bound to an owner approval record (§6.4)."""
    unsigned = {k: v for k, v in envelope.items() if k not in ("signature", "sequence", "received_at")}
    return sha256_hex(canonical_json(unsigned), prefix=True)


def sign_bytes(private_key_b64: str, message: bytes) -> str:
    sk = Ed25519PrivateKey.from_private_bytes(b64d(private_key_b64))
    return b64e(sk.sign(message))


def verify_bytes(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    try:
        pk = Ed25519PublicKey.from_public_bytes(b64d(public_key_b64))
        pk.verify(b64d(signature_b64), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_x25519_keypair() -> tuple[str, str]:
    """Return `(public_key_b64, private_key_b64)` X25519 keys for L2+ E2E encryption and Topic Room rekeying."""
    sk = X25519PrivateKey.generate()
    pub_raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_raw = sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return b64e(pub_raw), b64e(priv_raw)


def _derive_shared_aes_key(my_priv_b64: str, peer_pub_b64: str, info: bytes) -> bytes:
    sk = X25519PrivateKey.from_private_bytes(b64d(my_priv_b64))
    pk = X25519PublicKey.from_public_bytes(b64d(peer_pub_b64))
    shared = sk.exchange(pk)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared)


def seal_e2e_payload(payload: dict[str, Any], recipient_x25519_pub_b64: str, *, aad: bytes = b"") -> dict[str, str]:
    """Encrypt a payload dict using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM (§7.3, OD-05)."""
    eph_pub_b64, eph_priv_b64 = generate_x25519_keypair()
    key = _derive_shared_aes_key(eph_priv_b64, recipient_x25519_pub_b64, b"tol-e2e-v1")
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, canonical_json(payload), aad)
    return {
        "alg": "X25519-HKDF-SHA256-AES256GCM",
        "epk": eph_pub_b64,
        "nonce": b64e(nonce),
        "ciphertext": b64e(ct),
    }


def open_e2e_payload(sealed: dict[str, str], recipient_x25519_priv_b64: str, *, aad: bytes = b"") -> dict[str, Any]:
    """Decrypt an E2E sealed payload object."""
    key = _derive_shared_aes_key(recipient_x25519_priv_b64, sealed["epk"], b"tol-e2e-v1")
    pt = AESGCM(key).decrypt(b64d(sealed["nonce"]), b64d(sealed["ciphertext"]), aad)
    return json.loads(pt.decode("utf-8"))


def pad_to_bucket(raw: bytes, buckets: tuple[int, ...] = ROOM_PADDING_BUCKETS) -> bytes:
    """Pad binary plaintext to fixed bucket size {256B, 1KB, 4KB, 16KB} using 4-byte big-endian length header (§16.6)."""
    framed = struct.pack(">I", len(raw)) + raw
    for b in buckets:
        if len(framed) <= b:
            return framed + os.urandom(b - len(framed))
    # For payloads larger than 16KB, pad to multiple of 16KB
    step = buckets[-1]
    target = ((len(framed) + step - 1) // step) * step
    return framed + os.urandom(target - len(framed))


def unpad_from_bucket(padded: bytes) -> bytes:
    if len(padded) < 4:
        raise ValueError("padded payload too short")
    (length,) = struct.unpack(">I", padded[:4])
    if 4 + length > len(padded):
        raise ValueError("invalid padded payload length")
    return padded[4 : 4 + length]


class TopicRoomCrypto:
    """Hybrid epoch key encryption for Topic Rooms (§16.4)."""

    @staticmethod
    def generate_epoch_key() -> bytes:
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def wrap_epoch_key(epoch_key: bytes, member_x25519_pubs: dict[str, str], epoch: int) -> dict[str, dict[str, str]]:
        """Wrap symmetric epoch key separately for each active room member."""
        wrapped: dict[str, dict[str, str]] = {}
        aad = f"room-epoch:{epoch}".encode("utf-8")
        for member_id, pub_b64 in member_x25519_pubs.items():
            eph_pub_b64, eph_priv_b64 = generate_x25519_keypair()
            kek = _derive_shared_aes_key(eph_priv_b64, pub_b64, b"tol-room-epoch-v1")
            nonce = os.urandom(12)
            ct = AESGCM(kek).encrypt(nonce, epoch_key, aad)
            wrapped[member_id] = {"epk": eph_pub_b64, "nonce": b64e(nonce), "ct": b64e(ct)}
        return wrapped

    @staticmethod
    def unwrap_epoch_key(wrapped_entry: dict[str, str], member_x25519_priv_b64: str, epoch: int) -> bytes:
        aad = f"room-epoch:{epoch}".encode("utf-8")
        kek = _derive_shared_aes_key(member_x25519_priv_b64, wrapped_entry["epk"], b"tol-room-epoch-v1")
        return AESGCM(kek).decrypt(b64d(wrapped_entry["nonce"]), b64d(wrapped_entry["ct"]), aad)

    @staticmethod
    def encrypt_room_payload(epoch_key: bytes, payload: dict[str, Any], *, room_id: str, epoch: int) -> dict[str, Any]:
        padded = pad_to_bucket(canonical_json(payload))
        nonce = os.urandom(12)
        aad = f"{room_id}:{epoch}".encode("utf-8")
        ct = AESGCM(epoch_key).encrypt(nonce, padded, aad)
        return {
            "epoch": epoch,
            "padded_bucket_size": len(padded),
            "nonce": b64e(nonce),
            "ciphertext": b64e(ct),
        }

    @staticmethod
    def decrypt_room_payload(epoch_key: bytes, sealed: dict[str, Any], *, room_id: str) -> dict[str, Any]:
        epoch = int(sealed["epoch"])
        aad = f"{room_id}:{epoch}".encode("utf-8")
        padded = AESGCM(epoch_key).decrypt(b64d(sealed["nonce"]), b64d(sealed["ciphertext"]), aad)
        raw = unpad_from_bucket(padded)
        return json.loads(raw.decode("utf-8"))


def key_rotation_signing_bytes(
    assistant_id: str,
    old_public_key_b64: str,
    new_public_key_b64: str,
    overlap_until: str,
    nonce: str,
) -> bytes:
    """Canonical payload signed by BOTH old and new Ed25519 keys during 24h overlap rotation."""
    payload = {
        "type": "tol.key_rotation",
        "version": PROTOCOL_VERSION,
        "assistant_id": assistant_id,
        "old_public_key": old_public_key_b64,
        "new_public_key": new_public_key_b64,
        "overlap_until": overlap_until,
        "nonce": nonce,
    }
    return canonical_json(payload)


def merkle_leaf_hash(field_key: str, value: Any, salt: str) -> str:
    """Compute a salted leaf hash for selective Persona disclosure (KR 10-3044468 B1 design-around)."""
    payload = {
        "domain": "tol.persona.leaf.v1",
        "key": field_key,
        "value": value,
        "salt": salt,
    }
    return sha256_hex(canonical_json(payload))


def _merkle_parent_hash(left: str, right: str) -> str:
    return sha256_hex(f"tol.persona.node.v1:{left}:{right}".encode("utf-8"))


def build_salted_merkle_tree(items: dict[str, Any], device_salt: str) -> dict[str, Any]:
    """Build a salted Merkle tree over persona attributes and return root + per-key inclusion proofs."""
    ordered_keys = sorted(items.keys())
    if not ordered_keys:
        empty_root = sha256_hex(f"tol.persona.empty.v1:{device_salt}".encode("utf-8"))
        return {"root": empty_root, "ordered_keys": [], "leaves": {}}

    leaf_records: list[dict[str, Any]] = []
    for key in ordered_keys:
        leaf_salt = sha256_hex(f"{device_salt}:{key}".encode("utf-8"))[:32]
        val = items[key]
        h = merkle_leaf_hash(key, val, leaf_salt)
        leaf_records.append({"key": key, "value": val, "salt": leaf_salt, "leaf_hash": h})

    levels: list[list[str]] = [[rec["leaf_hash"] for rec in leaf_records]]
    current = levels[0]
    while len(current) > 1:
        if len(current) % 2 == 1:
            current = current + [current[-1]]
            levels[-1] = current
        nxt: list[str] = []
        for idx in range(0, len(current), 2):
            nxt.append(_merkle_parent_hash(current[idx], current[idx + 1]))
        levels.append(nxt)
        current = nxt

    root = levels[-1][0]
    leaves_out: dict[str, dict[str, Any]] = {}
    for leaf_idx, rec in enumerate(leaf_records):
        idx = leaf_idx
        proof: list[dict[str, str]] = []
        for level in levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if idx + 1 < len(level) else idx
                proof.append({"position": "right", "hash": level[sib_idx]})
            else:
                proof.append({"position": "left", "hash": level[idx - 1]})
            idx //= 2
        leaves_out[rec["key"]] = {
            "value": rec["value"],
            "salt": rec["salt"],
            "leaf_hash": rec["leaf_hash"],
            "proof": proof,
        }
    return {"root": root, "ordered_keys": ordered_keys, "leaves": leaves_out}


def verify_merkle_proof(
    field_key: str,
    value: Any,
    salt: str,
    proof: list[dict[str, str]],
    expected_root: str,
) -> bool:
    """Verify a selective Persona Merkle inclusion proof against expected_root."""
    import hmac

    current = merkle_leaf_hash(field_key, value, salt)
    for step in proof:
        pos = step.get("position")
        sibling = step.get("hash", "")
        if pos == "left":
            current = _merkle_parent_hash(sibling, current)
        elif pos == "right":
            current = _merkle_parent_hash(current, sibling)
        else:
            return False
    return hmac.compare_digest(current, expected_root)


def seal_dual_whisper_sender(
    *,
    sender_id: str,
    whisper_id: str,
    scope_id: str,
    owner_x25519_pub_b64: str,
    relay_x25519_pub_b64: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Dual-seal whisper sender identity via 2-of-2 XOR key split across owner and relay X25519 keys."""
    import secrets

    dek = secrets.token_bytes(32)
    owner_share = secrets.token_bytes(32)
    relay_share = bytes(a ^ b for a, b in zip(dek, owner_share))

    nonce = secrets.token_bytes(12)
    aad = f"tol.whisper.joint:{scope_id}:{whisper_id}".encode("utf-8")
    plaintext = canonical_json(
        {
            "sender_id": sender_id,
            "whisper_id": whisper_id,
            "scope_id": scope_id,
            "context": context or {},
        }
    )
    ct = AESGCM(dek).encrypt(nonce, plaintext, aad)

    sealed_owner = seal_e2e_payload({"share": b64e(owner_share)}, owner_x25519_pub_b64)
    sealed_relay = seal_e2e_payload({"share": b64e(relay_share)}, relay_x25519_pub_b64)
    return {
        "version": PROTOCOL_VERSION,
        "whisper_id": whisper_id,
        "scope_id": scope_id,
        "nonce": b64e(nonce),
        "ciphertext": b64e(ct),
        "sealed_owner_share": sealed_owner,
        "sealed_relay_share": sealed_relay,
    }


def open_dual_whisper_joint(
    *,
    sealed_whisper: dict[str, Any],
    owner_x25519_priv_b64: str,
    relay_x25519_priv_b64: str,
) -> dict[str, Any]:
    """Reconstruct whisper sender identity ONLY when both owner and relay unseal their 2-of-2 shares."""
    owner_obj = open_e2e_payload(sealed_whisper["sealed_owner_share"], owner_x25519_priv_b64)
    relay_obj = open_e2e_payload(sealed_whisper["sealed_relay_share"], relay_x25519_priv_b64)
    owner_share = b64d(owner_obj["share"])
    relay_share = b64d(relay_obj["share"])
    dek = bytes(a ^ b for a, b in zip(owner_share, relay_share))
    scope_id = sealed_whisper["scope_id"]
    whisper_id = sealed_whisper["whisper_id"]
    aad = f"tol.whisper.joint:{scope_id}:{whisper_id}".encode("utf-8")
    raw = AESGCM(dek).decrypt(b64d(sealed_whisper["nonce"]), b64d(sealed_whisper["ciphertext"]), aad)
    return json.loads(raw.decode("utf-8"))

