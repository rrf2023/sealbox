"""All Sealbox cryptographic operations, implemented through PyNaCl/libsodium."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import stat
import uuid
from dataclasses import dataclass
from typing import Final

from nacl import bindings, exceptions, utils, pwhash

PROTOCOL_VERSION: Final = 1
DOMAIN_MESSAGE: Final = b"SEALBOX-MESSAGE-V1"
DOMAIN_FINGERPRINT: Final = b"SEALBOX-FINGERPRINT-V1"
DOMAIN_BACKUP: Final = b"SEALBOX-IDENTITY-BACKUP-V1"
KEY_BYTES: Final = 32
NONCE_BYTES: Final = bindings.crypto_box_NONCEBYTES
SIGNATURE_BYTES: Final = bindings.crypto_sign_BYTES
ARGON_OPS: Final = 3
ARGON_MEMORY: Final = 64 * 1024 * 1024


class CryptoError(ValueError):
    """A safe, readable cryptographic operation error."""


@dataclass(frozen=True)
class IdentityKeys:
    identity_id: str
    box_public: bytes
    box_secret: bytes
    sign_public: bytes
    sign_secret: bytes


@dataclass(frozen=True)
class SignedMessage:
    sender_id: str
    sender_box_public: bytes
    sender_sign_public: bytes
    recipient_box_public: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes
    version: int = PROTOCOL_VERSION
    mode: str = "keypair"


def generate_identity(identity_id: str | None = None) -> IdentityKeys:
    """Create independent X25519/crypto_box and Ed25519 key pairs."""
    identity_id = str(uuid.UUID(identity_id)) if identity_id else str(uuid.uuid4())
    box_public, box_secret = bindings.crypto_box_keypair()
    sign_public, sign_secret = bindings.crypto_sign_keypair()
    return IdentityKeys(identity_id, box_public, box_secret, sign_public, sign_secret)


def fingerprint(box_public: bytes, sign_public: bytes) -> str:
    _require_length(box_public, KEY_BYTES, "Invalid X25519 public key")
    _require_length(sign_public, KEY_BYTES, "Invalid Ed25519 public key")
    digest = hashlib.blake2b(DOMAIN_FINGERPRINT + box_public + sign_public, digest_size=32).hexdigest()
    return " ".join(digest[i : i + 4] for i in range(0, 64, 4))


def canonical_message(message: SignedMessage) -> bytes:
    """Fixed-order, length-unambiguous signed representation."""
    _validate_message_shape(message, require_signature=False)
    sender_uuid = uuid.UUID(message.sender_id).bytes
    mode = message.mode.encode("ascii")
    return b"".join(
        (
            DOMAIN_MESSAGE,
            bytes((message.version,)),
            struct.pack(">H", len(mode)),
            mode,
            sender_uuid,
            message.sender_box_public,
            message.sender_sign_public,
            message.recipient_box_public,
            message.nonce,
            struct.pack(">Q", len(message.ciphertext)),
            message.ciphertext,
        )
    )


def encrypt_and_sign(plaintext: str, sender: IdentityKeys, recipient_box_public: bytes) -> SignedMessage:
    _require_length(recipient_box_public, KEY_BYTES, "Invalid X25519 public key")
    try:
        raw = plaintext.encode("utf-8", errors="strict")
        nonce = utils.random(NONCE_BYTES)
        ciphertext = bindings.crypto_box(raw, nonce, recipient_box_public, sender.box_secret)
        unsigned = SignedMessage(
            sender.identity_id, sender.box_public, sender.sign_public, recipient_box_public,
            nonce, ciphertext, b"\x00" * SIGNATURE_BYTES,
        )
        signature = bindings.crypto_sign(canonical_message(unsigned), sender.sign_secret)[:SIGNATURE_BYTES]
        return SignedMessage(
            unsigned.sender_id, unsigned.sender_box_public, unsigned.sender_sign_public,
            unsigned.recipient_box_public, unsigned.nonce, unsigned.ciphertext, signature,
        )
    except (ValueError, TypeError) as exc:
        raise CryptoError("Could not encrypt this message") from exc


def verify_message(message: SignedMessage, pinned_box_public: bytes, pinned_sign_public: bytes) -> None:
    """Validate key pinning and signature; call before decrypt_message."""
    _validate_message_shape(message)
    if message.sender_box_public != pinned_box_public or message.sender_sign_public != pinned_sign_public:
        raise CryptoError("Sender key has changed")
    try:
        verified = bindings.crypto_sign_open(message.signature + canonical_message(message), pinned_sign_public)
    except (exceptions.BadSignatureError, ValueError, TypeError) as exc:
        raise CryptoError("Invalid signature") from exc
    if verified != canonical_message(message):
        raise CryptoError("Invalid signature")


def decrypt_message(message: SignedMessage, recipient: IdentityKeys) -> str:
    """Decrypt only after an explicit successful verify_message call by the caller."""
    _validate_message_shape(message)
    if message.recipient_box_public != recipient.box_public:
        raise CryptoError("Message addressed to another identity")
    try:
        plaintext = bindings.crypto_box_open(
            message.ciphertext, message.nonce, message.sender_box_public, recipient.box_secret
        )
        return plaintext.decode("utf-8", errors="strict")
    except (exceptions.CryptoError, ValueError, UnicodeDecodeError) as exc:
        raise CryptoError("Message decryption failed") from exc


def export_identity_backup(identity: IdentityKeys, passphrase: str) -> bytes:
    if len(passphrase) < 12:
        raise CryptoError("Passphrase must be at least 12 characters")
    _validate_identity(identity)
    payload = json.dumps(
        {
            "version": PROTOCOL_VERSION,
            "identity_id": identity.identity_id,
            "box_public": _b64(identity.box_public),
            "box_secret": _b64(identity.box_secret),
            "sign_public": _b64(identity.sign_public),
            "sign_secret": _b64(identity.sign_secret),
        }, separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    salt = utils.random(pwhash.argon2id.SALTBYTES)
    nonce = utils.random(bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
    key = bytearray(pwhash.argon2id.kdf(
        bindings.crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
        passphrase.encode("utf-8"), salt,
        opslimit=ARGON_OPS, memlimit=ARGON_MEMORY,
    ))
    try:
        ciphertext = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            payload, DOMAIN_BACKUP, nonce, bytes(key)
        )
        container = {
            "format": "sealbox-identity-backup",
            "version": PROTOCOL_VERSION,
            "kdf": "argon2id13",
            "opslimit": ARGON_OPS,
            "memlimit": ARGON_MEMORY,
            "salt": _b64(salt),
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
        }
        return (json.dumps(container, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    finally:
        _zero(key)


def import_identity_backup(data: bytes, passphrase: str) -> IdentityKeys:
    if len(passphrase) < 12:
        raise CryptoError("Passphrase must be at least 12 characters")
    if len(data) > 1024 * 1024:
        raise CryptoError("Invalid identity backup")
    try:
        container = json.loads(data.decode("utf-8"))
        if set(container) != {"format", "version", "kdf", "opslimit", "memlimit", "salt", "nonce", "ciphertext"}:
            raise ValueError
        if (container["format"], container["version"], container["kdf"], container["opslimit"], container["memlimit"]) != (
            "sealbox-identity-backup", PROTOCOL_VERSION, "argon2id13", ARGON_OPS, ARGON_MEMORY
        ):
            raise ValueError
        salt = _unb64(container["salt"])
        nonce = _unb64(container["nonce"])
        ciphertext = _unb64(container["ciphertext"])
        _require_length(salt, pwhash.argon2id.SALTBYTES, "Invalid identity backup")
        _require_length(nonce, bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Invalid identity backup")
        key = bytearray(pwhash.argon2id.kdf(
            bindings.crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
            passphrase.encode("utf-8"), salt,
            opslimit=ARGON_OPS, memlimit=ARGON_MEMORY,
        ))
        try:
            clear = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                ciphertext, DOMAIN_BACKUP, nonce, bytes(key)
            )
        finally:
            _zero(key)
        raw = json.loads(clear.decode("utf-8"))
        if set(raw) != {"version", "identity_id", "box_public", "box_secret", "sign_public", "sign_secret"}:
            raise ValueError
        if raw["version"] != PROTOCOL_VERSION:
            raise ValueError
        identity = IdentityKeys(
            str(uuid.UUID(raw["identity_id"])), _unb64(raw["box_public"]),
            _unb64(raw["box_secret"]), _unb64(raw["sign_public"]), _unb64(raw["sign_secret"]),
        )
        _validate_identity(identity)
        return identity
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("Could not unlock or validate identity backup") from exc


def _validate_identity(identity: IdentityKeys) -> None:
    try:
        uuid.UUID(identity.identity_id)
        _require_length(identity.box_public, KEY_BYTES, "Invalid identity key")
        _require_length(identity.box_secret, KEY_BYTES, "Invalid identity key")
        _require_length(identity.sign_public, KEY_BYTES, "Invalid identity key")
        _require_length(identity.sign_secret, bindings.crypto_sign_SECRETKEYBYTES, "Invalid identity key")
        if bindings.crypto_scalarmult_base(identity.box_secret) != identity.box_public:
            raise ValueError
        if bindings.crypto_sign_ed25519_sk_to_pk(identity.sign_secret) != identity.sign_public:
            raise ValueError
    except Exception as exc:
        raise CryptoError("Invalid identity key material") from exc


def _validate_message_shape(message: SignedMessage, require_signature: bool = True) -> None:
    try:
        if message.version != PROTOCOL_VERSION or message.mode != "keypair":
            raise ValueError
        uuid.UUID(message.sender_id)
        _require_length(message.sender_box_public, KEY_BYTES, "Invalid X25519 public key")
        _require_length(message.sender_sign_public, KEY_BYTES, "Invalid Ed25519 public key")
        _require_length(message.recipient_box_public, KEY_BYTES, "Invalid X25519 public key")
        _require_length(message.nonce, NONCE_BYTES, "Invalid nonce")
        if not message.ciphertext:
            raise ValueError
        if require_signature:
            _require_length(message.signature, SIGNATURE_BYTES, "Invalid signature")
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("Malformed message") from exc


def _require_length(value: bytes, length: int, error: str) -> None:
    if not isinstance(value, bytes) or len(value) != length:
        raise CryptoError(error)


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def _zero(buffer: bytearray) -> None:
    try:
        bindings.sodium_memzero(buffer)
    except (AttributeError, TypeError):
        buffer[:] = b"\x00" * len(buffer)

# Streaming file container. Each chunk is independently authenticated and signed,
# so large files can be processed with bounded memory and verified incrementally.
FILE_MAGIC: Final = b"SEALBOX-FILE\x00"
FILE_VERSION: Final = 1
FILE_CHUNK_SIZE: Final = 1024 * 1024
FILE_MAX_HEADER: Final = 64 * 1024
FILE_TAG_BYTES: Final = bindings.crypto_aead_xchacha20poly1305_ietf_ABYTES
FILE_NONCE_BYTES: Final = bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
DOMAIN_FILE_HEADER: Final = b"SEALBOX-FILE-HEADER-V1"
DOMAIN_FILE_CHUNK: Final = b"SEALBOX-FILE-CHUNK-V1"


def inspect_file_header(path: str | "os.PathLike[str]") -> dict:
    """Read bounded, unauthenticated routing metadata from a Sealbox file."""
    import os
    try:
        with open(path, "rb") as stream:
            if stream.read(len(FILE_MAGIC)) != FILE_MAGIC:
                raise ValueError("Not a Sealbox encrypted file")
            raw_len = stream.read(4)
            if len(raw_len) != 4:
                raise ValueError("Truncated encrypted file header")
            header_len = struct.unpack(">I", raw_len)[0]
            if not 1 <= header_len <= FILE_MAX_HEADER:
                raise ValueError("Invalid encrypted file header length")
            raw = stream.read(header_len)
            signature = stream.read(SIGNATURE_BYTES)
            if len(raw) != header_len or len(signature) != SIGNATURE_BYTES:
                raise ValueError("Truncated encrypted file header")
            header = json.loads(raw.decode("utf-8"))
            expected = {"format", "version", "sender_id", "sender_box_public", "sender_sign_public", "recipient_box_public", "nonce_prefix", "wrapped_key", "chunk_size", "file_size", "chunk_count"}
            if not isinstance(header, dict) or set(header) != expected:
                raise ValueError("Invalid encrypted file header")
            if header["format"] != "sealbox-file" or header["version"] != FILE_VERSION:
                raise ValueError("Unsupported Sealbox file version")
            uuid.UUID(header["sender_id"])
            _require_length(_unb64(header["sender_box_public"]), KEY_BYTES, "Invalid sender key")
            _require_length(_unb64(header["sender_sign_public"]), KEY_BYTES, "Invalid sender key")
            _require_length(_unb64(header["recipient_box_public"]), KEY_BYTES, "Invalid recipient key")
            _require_length(_unb64(header["nonce_prefix"]), FILE_NONCE_BYTES - 8, "Invalid file nonce")
            _require_length(_unb64(header["wrapped_key"]), KEY_BYTES + bindings.crypto_box_SEALBYTES, "Invalid wrapped file key")
            if header["chunk_size"] != FILE_CHUNK_SIZE:
                raise ValueError("Unsupported file chunk size")
            file_size, chunk_count = header["file_size"], header["chunk_count"]
            if type(file_size) is not int or file_size < 0 or type(chunk_count) is not int or chunk_count < 0:
                raise ValueError("Invalid encrypted file size")
            expected_chunks = (file_size + FILE_CHUNK_SIZE - 1) // FILE_CHUNK_SIZE
            if chunk_count != expected_chunks or chunk_count > 2**64 - 1:
                raise ValueError("Invalid encrypted file chunk count")
            return {"header": header, "header_bytes": raw, "signature": signature}
    except CryptoError:
        raise
    except Exception as exc:
        if isinstance(exc, (OSError, ValueError)) and str(exc).startswith(("Not a Sealbox", "Truncated", "Invalid", "Unsupported")):
            raise CryptoError(str(exc)) from exc
        raise CryptoError("Could not read encrypted file header") from exc


def encrypt_file(source_path: str | "os.PathLike[str]", output_path: str | "os.PathLike[str]", sender: IdentityKeys, recipient_box_public: bytes) -> None:
    """Encrypt a file to a recipient, streaming 1 MiB authenticated chunks."""
    import os
    import tempfile
    _validate_identity(sender)
    _require_length(recipient_box_public, KEY_BYTES, "Invalid recipient public key")
    source = os.fspath(source_path)
    destination = os.fspath(output_path)
    try:
        source_stat = os.stat(source)
        if not stat.S_ISREG(source_stat.st_mode):
            raise CryptoError("Select a regular file")
        source_size = source_stat.st_size
    except OSError as exc:
        raise CryptoError("Could not read the source file") from exc
    chunk_count = (source_size + FILE_CHUNK_SIZE - 1) // FILE_CHUNK_SIZE
    if chunk_count > 2**64 - 1:
        raise CryptoError("File is too large for this format")
    if os.path.abspath(source) == os.path.abspath(destination):
        raise CryptoError("Choose a different output file")
    file_key = bytearray(utils.random(KEY_BYTES))
    nonce_prefix = utils.random(FILE_NONCE_BYTES - 8)
    wrapped_key = bindings.crypto_box_seal(bytes(file_key), recipient_box_public)
    header = {
        "format": "sealbox-file", "version": FILE_VERSION,
        "sender_id": sender.identity_id,
        "sender_box_public": _b64(sender.box_public),
        "sender_sign_public": _b64(sender.sign_public),
        "recipient_box_public": _b64(recipient_box_public),
        "nonce_prefix": _b64(nonce_prefix), "wrapped_key": _b64(wrapped_key),
        "chunk_size": FILE_CHUNK_SIZE,
        "file_size": source_size,
        "chunk_count": chunk_count,
    }
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(header_bytes) > FILE_MAX_HEADER:
        _zero(file_key)
        raise CryptoError("Encrypted file metadata is too large")
    header_signature = bindings.crypto_sign(DOMAIN_FILE_HEADER + header_bytes, sender.sign_secret)[:SIGNATURE_BYTES]
    header_digest = hashlib.blake2b(header_bytes, digest_size=32).digest()
    temp_path = None
    try:
        with open(source, "rb") as inp, tempfile.NamedTemporaryFile("wb", dir=os.path.dirname(os.path.abspath(destination)) or ".", prefix=".sealbox-", delete=False) as out:
            temp_path = out.name
            os.chmod(temp_path, 0o600)
            out.write(FILE_MAGIC)
            out.write(struct.pack(">I", len(header_bytes)))
            out.write(header_bytes)
            out.write(header_signature)
            index = 0
            processed_bytes = 0
            opened_stat = os.fstat(inp.fileno())
            if opened_stat.st_size != source_size or (opened_stat.st_dev, opened_stat.st_ino) != (source_stat.st_dev, source_stat.st_ino):
                raise CryptoError("Source file changed before encryption")
            while True:
                chunk = inp.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                if index >= 2**64 - 1:
                    raise CryptoError("File is too large for this format")
                nonce = nonce_prefix + struct.pack(">Q", index)
                aad = DOMAIN_FILE_CHUNK + header_digest + struct.pack(">Q", index)
                ciphertext = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(chunk, aad, nonce, bytes(file_key))
                record_len = struct.pack(">I", len(ciphertext))
                signature = bindings.crypto_sign(DOMAIN_FILE_CHUNK + header_digest + struct.pack(">Q", index) + record_len + ciphertext, sender.sign_secret)[:SIGNATURE_BYTES]
                out.write(record_len)
                out.write(ciphertext)
                out.write(signature)
                index += 1
                processed_bytes += len(chunk)
            final_stat = os.fstat(inp.fileno())
            if (processed_bytes != source_size or index != chunk_count or
                    final_stat.st_size != source_size or final_stat.st_mtime_ns != opened_stat.st_mtime_ns):
                raise CryptoError("Source file changed during encryption; no output was saved")
            out.write(b"\x00\x00\x00\x00")
            out.flush()
            os.fsync(out.fileno())
        _publish_new_file(temp_path, destination)
        temp_path = None
    except CryptoError:
        raise
    except FileExistsError as exc:
        raise CryptoError("The output file already exists; choose another name") from exc
    except Exception as exc:
        raise CryptoError("File encryption failed") from exc
    finally:
        _zero(file_key)
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def decrypt_file(source_path: str | "os.PathLike[str]", output_path: str | "os.PathLike[str]", recipient: IdentityKeys, trusted_sender_box_public: bytes, trusted_sender_sign_public: bytes) -> None:
    """Verify sender/header/chunks and decrypt to a new file atomically."""
    import os
    import tempfile
    _validate_identity(recipient)
    metadata = inspect_file_header(source_path)
    header, header_bytes, header_signature = metadata["header"], metadata["header_bytes"], metadata["signature"]
    sender_box = _unb64(header["sender_box_public"])
    sender_sign = _unb64(header["sender_sign_public"])
    recipient_box = _unb64(header["recipient_box_public"])
    if sender_box != trusted_sender_box_public or sender_sign != trusted_sender_sign_public:
        raise CryptoError("File sender identity does not match a verified contact")
    if recipient_box != recipient.box_public:
        raise CryptoError("This file is encrypted for a different identity")
    try:
        verified_header = bindings.crypto_sign_open(header_signature + DOMAIN_FILE_HEADER + header_bytes, trusted_sender_sign_public)
        if verified_header != DOMAIN_FILE_HEADER + header_bytes:
            raise ValueError
    except Exception as exc:
        raise CryptoError("Encrypted file header signature is invalid") from exc
    try:
        wrapped = _unb64(header["wrapped_key"])
        file_key = bytearray(bindings.crypto_box_seal_open(wrapped, recipient.box_public, recipient.box_secret))
        _require_length(bytes(file_key), KEY_BYTES, "Invalid file encryption key")
    except Exception as exc:
        raise CryptoError("Could not unlock the file encryption key") from exc

    source = os.fspath(source_path)
    destination = os.fspath(output_path)
    if os.path.abspath(source) == os.path.abspath(destination):
        _zero(file_key)
        raise CryptoError("Choose a different output file")
    header_digest = hashlib.blake2b(header_bytes, digest_size=32).digest()
    nonce_prefix = _unb64(header["nonce_prefix"])
    temp_path = None
    try:
        with open(source, "rb") as inp, tempfile.NamedTemporaryFile("wb", dir=os.path.dirname(os.path.abspath(destination)) or ".", prefix=".sealbox-", delete=False) as out:
            temp_path = out.name
            os.chmod(temp_path, 0o600)
            inp.seek(len(FILE_MAGIC) + 4 + len(header_bytes) + SIGNATURE_BYTES)
            index = 0
            total_clear = 0
            previous_chunk_size = FILE_CHUNK_SIZE
            while True:
                raw_len = inp.read(4)
                if len(raw_len) != 4:
                    raise CryptoError("Encrypted file is truncated or missing its end marker")
                record_len = struct.unpack(">I", raw_len)[0]
                if record_len == 0:
                    if inp.read(1):
                        raise CryptoError("Unexpected data after encrypted file end marker")
                    if index != header["chunk_count"] or total_clear != header["file_size"]:
                        raise CryptoError("Encrypted file is truncated or incomplete")
                    break
                if previous_chunk_size != FILE_CHUNK_SIZE:
                    raise CryptoError("Invalid encrypted file chunk sequence")
                if record_len < FILE_TAG_BYTES + 1 or record_len > FILE_CHUNK_SIZE + FILE_TAG_BYTES:
                    raise CryptoError("Invalid encrypted file chunk length")
                ciphertext = inp.read(record_len)
                signature = inp.read(SIGNATURE_BYTES)
                if len(ciphertext) != record_len or len(signature) != SIGNATURE_BYTES:
                    raise CryptoError("Encrypted file is truncated")
                signed = DOMAIN_FILE_CHUNK + header_digest + struct.pack(">Q", index) + raw_len + ciphertext
                try:
                    opened = bindings.crypto_sign_open(signature + signed, trusted_sender_sign_public)
                    if opened != signed:
                        raise ValueError
                except Exception as exc:
                    raise CryptoError(f"File chunk {index + 1} signature is invalid") from exc
                nonce = nonce_prefix + struct.pack(">Q", index)
                aad = DOMAIN_FILE_CHUNK + header_digest + struct.pack(">Q", index)
                try:
                    clear = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, bytes(file_key))
                except Exception as exc:
                    raise CryptoError(f"File chunk {index + 1} authentication failed") from exc
                expected_clear = min(FILE_CHUNK_SIZE, header["file_size"] - total_clear)
                if expected_clear <= 0 or len(clear) != expected_clear:
                    raise CryptoError("Invalid file chunk size or sequence")
                previous_chunk_size = len(clear)
                out.write(clear)
                total_clear += len(clear)
                index += 1
            out.flush()
            os.fsync(out.fileno())
        _publish_new_file(temp_path, destination)
        temp_path = None
    except CryptoError:
        raise
    except FileExistsError as exc:
        raise CryptoError("The output file already exists; choose another name") from exc
    except Exception as exc:
        raise CryptoError("File decryption failed") from exc
    finally:
        _zero(file_key)
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def _publish_new_file(temp_path: str, destination: str) -> None:
    """Atomically publish on the destination filesystem without clobbering a file."""
    import os
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(destination, flags, 0o600)
    try:
        os.close(descriptor)
        os.replace(temp_path, destination)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(destination)
        except OSError:
            pass
        raise
