"""Version-2 password and combined-factor text-message encryption.

The original signed public-key message format remains in crypto.py/armor.py.
V2 password modes use Argon2id13 and XChaCha20-Poly1305. Combined mode
requires both the password and the recipient's X25519 private key.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets

from nacl import bindings, exceptions, pwhash, utils

from . import crypto

BEGIN = "-----BEGIN SEALBOX MESSAGE V2-----"
END = "-----END SEALBOX MESSAGE V2-----"
FORMAT = "sealbox-message-v2"
VERSION = 2
OPS = 3
MEM = 64 * 1024 * 1024
MAX_ARMOR = 16 * 1024 * 1024
DOMAIN = b"SEALBOX-MESSAGE-V2"
NONCE_BYTES = bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
KEY_BYTES = bindings.crypto_aead_xchacha20poly1305_ietf_KEYBYTES


def _derive(password: str, salt: bytes) -> bytearray:
    if not isinstance(password, str) or len(password) < 12:
        raise crypto.CryptoError("Message password must be at least 12 characters")
    try:
        return bytearray(pwhash.argon2id.kdf(
            KEY_BYTES, password.encode("utf-8", "strict"), salt,
            opslimit=OPS, memlimit=MEM,
        ))
    except Exception as exc:
        raise crypto.CryptoError("Could not derive message password key") from exc


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise crypto.CryptoError("Invalid encrypted message encoding") from exc


def _canonical(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def encrypt_message(plaintext: str, mode: str, *, password: str,
                    recipient_public: bytes | None = None) -> str:
    """Return an ASCII-armored V2 message in password or combined mode."""
    if mode not in {"password", "combined"}:
        raise crypto.CryptoError("Unsupported password message mode")
    if not isinstance(plaintext, str):
        raise crypto.CryptoError("Message must be text")
    if not isinstance(password, str) or len(password) < 12:
        raise crypto.CryptoError("Message password must be at least 12 characters")
    if mode == "combined":
        crypto._require_length(recipient_public, 32, "Invalid recipient public key")

    raw = plaintext.encode("utf-8", "strict")
    if len(raw) > 8 * 1024 * 1024:
        raise crypto.CryptoError("Text message is too large (8 MiB maximum)")

    salt = utils.random(pwhash.argon2id.SALTBYTES)
    nonce = utils.random(NONCE_BYTES)
    header = {
        "format": FORMAT, "version": VERSION, "mode": mode,
        "kdf": "argon2id13", "opslimit": OPS, "memlimit": MEM,
        "salt": _b64(salt), "nonce": _b64(nonce),
    }
    if mode == "combined":
        factor = utils.random(32)
        header["recipient_x25519"] = _b64(recipient_public)
        header["sealed_factor"] = _b64(bindings.crypto_box_seal(factor, recipient_public))
    else:
        factor = None

    pw_key = _derive(password, salt)
    content_key = None
    try:
        if mode == "combined":
            # The recipient factor is independently sealed to the recipient.
            # Neither factor alone reveals the key used for message AEAD.
            content_key = bytearray(hashlib.blake2b(
                bytes(pw_key) + factor, digest_size=KEY_BYTES,
                person=b"SealboxMsgV2",
            ).digest())
        else:
            content_key = bytearray(pw_key)
        aad = DOMAIN + _canonical(header)
        ciphertext = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            raw, aad, nonce, bytes(content_key),
        )
        envelope = dict(header)
        envelope["ciphertext"] = _b64(ciphertext)
        encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return "\n".join((BEGIN, encoded, END))
    except Exception as exc:
        if isinstance(exc, crypto.CryptoError):
            raise
        raise crypto.CryptoError("Could not encrypt text message") from exc
    finally:
        crypto._zero(pw_key)
        if content_key is not None:
            crypto._zero(content_key)
        if factor is not None:
            factor = b"\x00" * len(factor)


def inspect_message(text: str) -> dict:
    if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > MAX_ARMOR:
        raise crypto.CryptoError("Encrypted message is too large or truncated")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) != 3 or lines[0] != BEGIN or lines[2] != END:
        raise crypto.CryptoError("Invalid or truncated Sealbox V2 message")
    try:
        data = json.loads(lines[1], object_pairs_hook=_unique_object)
        if not isinstance(data, dict):
            raise ValueError
        mode = data.get("mode")
        common = {"format", "version", "mode", "kdf", "opslimit", "memlimit", "salt", "nonce", "ciphertext"}
        required = common | ({"recipient_x25519", "sealed_factor"} if mode == "combined" else set())
        if mode not in {"password", "combined"} or set(data) != required:
            raise ValueError
        if type(data["version"]) is not int or type(data["opslimit"]) is not int or type(data["memlimit"]) is not int:
            raise ValueError
        if (data["format"], data["version"], data["kdf"], data["opslimit"], data["memlimit"]) != (
            FORMAT, VERSION, "argon2id13", OPS, MEM
        ):
            raise ValueError
        salt = _unb64(data["salt"])
        nonce = _unb64(data["nonce"])
        ciphertext = _unb64(data["ciphertext"])
        crypto._require_length(salt, pwhash.argon2id.SALTBYTES, "Invalid message salt")
        crypto._require_length(nonce, NONCE_BYTES, "Invalid message nonce")
        if not bindings.crypto_aead_xchacha20poly1305_ietf_ABYTES <= len(ciphertext) <= 8 * 1024 * 1024 + bindings.crypto_aead_xchacha20poly1305_ietf_ABYTES:
            raise ValueError
        header = {k: v for k, v in data.items() if k != "ciphertext"}
        if mode == "combined":
            recipient_public = _unb64(data["recipient_x25519"])
            sealed_factor = _unb64(data["sealed_factor"])
            crypto._require_length(recipient_public, 32, "Invalid recipient key")
            crypto._require_length(sealed_factor, 32 + bindings.crypto_box_SEALBYTES, "Invalid recipient envelope")
        return {"header": header, "ciphertext": ciphertext, "salt": salt, "nonce": nonce}
    except crypto.CryptoError:
        raise
    except Exception as exc:
        raise crypto.CryptoError("Invalid or unsupported Sealbox V2 message") from exc


def decrypt_message(text: str, password: str, recipient=None) -> str:
    meta = inspect_message(text)
    header, ciphertext = meta["header"], meta["ciphertext"]
    mode = header["mode"]
    pw_key = _derive(password, meta["salt"])
    content_key = None
    factor = None
    try:
        if mode == "combined":
            if recipient is None:
                raise crypto.CryptoError("This message requires the recipient's Sealbox identity as well as its password")
            crypto._validate_identity(recipient)
            if _unb64(header["recipient_x25519"]) != recipient.box_public:
                raise crypto.CryptoError("Message addressed to another identity")
            try:
                factor = bindings.crypto_box_seal_open(
                    _unb64(header["sealed_factor"]), recipient.box_public, recipient.box_secret,
                )
            except Exception as exc:
                raise crypto.CryptoError("The recipient identity cannot unlock this message") from exc
            content_key = bytearray(hashlib.blake2b(
                bytes(pw_key) + factor, digest_size=KEY_BYTES,
                person=b"SealboxMsgV2",
            ).digest())
        else:
            content_key = bytearray(pw_key)
        try:
            clear = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                ciphertext, DOMAIN + _canonical(header), meta["nonce"], bytes(content_key),
            )
            return clear.decode("utf-8", "strict")
        except (exceptions.CryptoError, UnicodeDecodeError, ValueError) as exc:
            raise crypto.CryptoError("Incorrect password, wrong recipient identity, or damaged message") from exc
    finally:
        crypto._zero(pw_key)
        if content_key is not None and content_key is not pw_key:
            crypto._zero(content_key)
        if factor is not None:
            factor = b"\x00" * len(factor)
