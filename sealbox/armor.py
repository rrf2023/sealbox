"""Strict ASCII armor parsing and encoding for Sealbox messages."""

from __future__ import annotations

import base64
import uuid

from .crypto import (
    NONCE_BYTES, SIGNATURE_BYTES, SignedMessage, KEY_BYTES,
    PROTOCOL_VERSION, _b64, _unb64,
)

BEGIN = "-----BEGIN SEALBOX MESSAGE-----"
END = "-----END SEALBOX MESSAGE-----"
EXPECTED_HEADER = (
    "version", "mode", "sender_id", "sender_x25519",
    "sender_ed25519", "recipient_x25519", "nonce", "signature",
)


class ArmorError(ValueError):
    pass


def encode_message(message: SignedMessage) -> str:
    lines = [
        BEGIN,
        f"version={message.version}",
        f"mode={message.mode}",
        f"sender_id={message.sender_id}",
        f"sender_x25519={_b64(message.sender_box_public)}",
        f"sender_ed25519={_b64(message.sender_sign_public)}",
        f"recipient_x25519={_b64(message.recipient_box_public)}",
        f"nonce={_b64(message.nonce)}",
        f"signature={_b64(message.signature)}",
        "",
        *[(_b64(message.ciphertext)[i:i+64]) for i in range(0, len(_b64(message.ciphertext)), 64)],
        END,
    ]
    return "\n".join(lines)


def decode_message(text: str) -> SignedMessage:
    if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > 16 * 1024 * 1024:
        raise ArmorError("Truncated armor")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or lines[0].strip() != BEGIN:
        raise ArmorError("Not a Sealbox message")
    if END not in lines:
        raise ArmorError("Truncated armor")
    end = lines.index(END)
    if len(lines) - 1 != end:
        raise ArmorError("Truncated armor")
    try:
        blank = lines.index("", 1, end)
    except ValueError:
        raise ArmorError("Malformed header")
    header_lines = lines[1:blank]
    ciphertext_lines = lines[blank+1:end]
    fields: dict[str, str] = {}
    for line in header_lines:
        if "=" not in line:
            raise ArmorError("Malformed header")
        key, value = line.split("=", 1)
        if not key or not value:
            raise ArmorError("Malformed header")
        if key in fields:
            raise ArmorError("Malformed header")
        if key not in EXPECTED_HEADER:
            raise ArmorError("Malformed header")
        fields[key] = value
    if set(fields) != set(EXPECTED_HEADER):
        raise ArmorError("Missing signature" if "signature" not in fields else "Malformed header")
    if fields["version"] != str(PROTOCOL_VERSION):
        raise ArmorError("Unsupported version")
    if fields["mode"] != "keypair":
        raise ArmorError("Malformed header")
    try:
        sender_id = str(uuid.UUID(fields["sender_id"]))
    except (ValueError, AttributeError):
        raise ArmorError("Malformed header")
    decoded = {}
    for key in ("sender_x25519", "sender_ed25519", "recipient_x25519", "nonce", "signature"):
        try:
            decoded[key] = base64.b64decode(fields[key].encode("ascii"), validate=True)
        except Exception:
            raise ArmorError("Invalid base64 encoding")
    if len(decoded["sender_x25519"]) != KEY_BYTES:
        raise ArmorError("Invalid X25519 public key")
    if len(decoded["sender_ed25519"]) != KEY_BYTES:
        raise ArmorError("Invalid Ed25519 public key")
    if len(decoded["recipient_x25519"]) != KEY_BYTES:
        raise ArmorError("Invalid X25519 public key")
    if len(decoded["nonce"]) != NONCE_BYTES:
        raise ArmorError("Invalid nonce")
    if len(decoded["signature"]) != SIGNATURE_BYTES:
        raise ArmorError("Invalid signature")
    if not ciphertext_lines:
        raise ArmorError("Empty ciphertext")
    try:
        ciphertext = base64.b64decode("".join(ciphertext_lines).encode("ascii"), validate=True)
    except Exception:
        raise ArmorError("Invalid base64 encoding")
    if not ciphertext:
        raise ArmorError("Empty ciphertext")
    return SignedMessage(
        sender_id=sender_id,
        sender_box_public=decoded["sender_x25519"],
        sender_sign_public=decoded["sender_ed25519"],
        recipient_box_public=decoded["recipient_x25519"],
        nonce=decoded["nonce"],
        ciphertext=ciphertext,
        signature=decoded["signature"],
    )
