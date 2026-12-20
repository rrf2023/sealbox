"""Version-2 streaming file encryption: password, public-key, and combined modes.

The v1 public-key container remains handled by crypto.encrypt_file/decrypt_file.
V2 uses a fresh random DEK, XChaCha20-Poly1305 chunk AEAD, Argon2id password
wrapping, and/or libsodium sealed boxes. It never writes plaintext to the
container and publishes output only after complete authenticated decryption.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
import uuid
from pathlib import Path

from nacl import bindings, utils, pwhash

from . import crypto

MAGIC = b"SEALBOX-FILE-V2\x00"
VERSION = 2
CHUNK = 1024 * 1024
MAX_HEADER = 64 * 1024
DOMAIN = b"SEALBOX-FILE-V2-CHUNK"
TAG = bindings.crypto_aead_xchacha20poly1305_ietf_ABYTES
NONCE = bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
OPS = 3
MEM = 64 * 1024 * 1024


def _derive(password: str, salt: bytes) -> bytearray:
    if not isinstance(password, str) or len(password) < 12:
        raise crypto.CryptoError("File password must be at least 12 characters")
    try:
        return bytearray(pwhash.argon2id.kdf(
            32, password.encode("utf-8", "strict"), salt,
            opslimit=OPS, memlimit=MEM))
    except Exception as exc:
        raise crypto.CryptoError("Could not derive file password key") from exc


def encrypt_file(source, destination, mode: str, *, recipient_public: bytes | None = None,
                 password: str | None = None) -> None:
    """Encrypt in one of: 'password', 'public-key', 'combined'."""
    if mode not in {"password", "public-key", "combined"}:
        raise crypto.CryptoError("Unsupported encryption mode")
    if mode in {"public-key", "combined"}:
        crypto._require_length(recipient_public, 32, "Invalid recipient public key")
    if mode in {"password", "combined"} and (not isinstance(password, str) or len(password) < 12):
        raise crypto.CryptoError("File password must be at least 12 characters")
    src, dst = os.fspath(source), os.fspath(destination)
    if os.path.abspath(src) == os.path.abspath(dst):
        raise crypto.CryptoError("Choose a different output file")
    try:
        st = os.stat(src)
        if not os.path.isfile(src):
            raise crypto.CryptoError("Select a regular file")
        size = st.st_size
    except OSError as exc:
        raise crypto.CryptoError("Could not read source file") from exc
    count = (size + CHUNK - 1) // CHUNK
    if count > 2**64 - 1:
        raise crypto.CryptoError("File is too large for this format")
    dek = bytearray(utils.random(32))
    salt = utils.random(pwhash.argon2id.SALTBYTES) if mode in {"password", "combined"} else b""
    nonce = utils.random(NONCE)
    header = {"format": "sealbox-file-v2", "version": VERSION, "mode": mode,
              "file_size": size, "chunk_size": CHUNK, "chunk_count": count,
              "nonce_prefix": crypto._b64(nonce[:-8])}
    pw_key = None
    try:
        if mode in {"password", "combined"}:
            pw_key = _derive(password, salt)
            wrap_key = bytes(pw_key)
            if mode == "combined":
                # The recipient envelope contains only an independent factor,
                # never the DEK. Both recipient private key AND password are
                # required to reconstruct the key that wraps the DEK.
                recipient_factor = utils.random(32)
                header["sealed_wrap"] = crypto._b64(bindings.crypto_box_seal(recipient_factor, recipient_public))
                wrap_key = hashlib.blake2b(bytes(pw_key) + recipient_factor, digest_size=32,
                                           person=b"SealboxV2Combo").digest()
            wrap_nonce = utils.random(NONCE)
            wrapped = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                bytes(dek), b"SEALBOX-FILE-V2-DEK", wrap_nonce, wrap_key)
            header.update({"kdf": "argon2id13", "opslimit": OPS, "memlimit": MEM,
                           "salt": crypto._b64(salt), "wrap_nonce": crypto._b64(wrap_nonce),
                           "password_wrap": crypto._b64(wrapped)})
        if mode == "public-key":
            header["recipient_box_public"] = crypto._b64(recipient_public)
            header["sealed_wrap"] = crypto._b64(bindings.crypto_box_seal(bytes(dek), recipient_public))
        # Authenticate metadata separately, including for zero-byte files where
        # there are no content chunks whose AAD could authenticate the header.
        header_core = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
        header_auth_nonce = utils.random(NONCE)
        header["header_auth_nonce"] = crypto._b64(header_auth_nonce)
        header["header_auth"] = crypto._b64(bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            b"", b"SEALBOX-FILE-V2-HEADER" + header_core, header_auth_nonce, bytes(dek)))
        raw = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
        if len(raw) > MAX_HEADER:
            raise crypto.CryptoError("File metadata too large")
        digest = hashlib.blake2b(raw, digest_size=32).digest()
        tmp = None
        try:
            with open(src, "rb") as inp, tempfile.NamedTemporaryFile("wb", dir=os.path.dirname(os.path.abspath(dst)) or ".", prefix=".sealbox-", delete=False) as out:
                tmp = out.name
                os.chmod(tmp, 0o600)
                if os.fstat(inp.fileno()).st_size != size:
                    raise crypto.CryptoError("Source changed before encryption")
                out.write(MAGIC + struct.pack(">I", len(raw)) + raw)
                prefix = nonce[:-8]
                i = 0
                total = 0
                while True:
                    chunk = inp.read(CHUNK)
                    if not chunk:
                        break
                    n = prefix + struct.pack(">Q", i)
                    aad = DOMAIN + digest + struct.pack(">Q", i)
                    cipher = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(chunk, aad, n, bytes(dek))
                    out.write(struct.pack(">I", len(cipher)) + cipher)
                    i += 1
                    total += len(chunk)
                if total != size or i != count or os.fstat(inp.fileno()).st_size != size:
                    raise crypto.CryptoError("Source changed during encryption")
                out.write(b"\x00\x00\x00\x00")
                out.flush(); os.fsync(out.fileno())
            crypto._publish_new_file(tmp, dst)
            tmp = None
        finally:
            if tmp:
                try: os.unlink(tmp)
                except OSError: pass
    finally:
        crypto._zero(dek)
        if pw_key is not None:
            crypto._zero(pw_key)


def inspect(path) -> dict:
    try:
        with open(path, "rb") as f:
            if f.read(len(MAGIC)) != MAGIC: raise ValueError
            b = f.read(4)
            if len(b) != 4: raise ValueError
            n = struct.unpack(">I", b)[0]
            if not 1 <= n <= MAX_HEADER: raise ValueError
            raw = f.read(n)
            if len(raw) != n: raise ValueError
            h = json.loads(raw)
            mode = h["mode"]
            common = {"format", "version", "mode", "file_size", "chunk_size", "chunk_count", "nonce_prefix"}
            if h.get("format") != "sealbox-file-v2" or h.get("version") != VERSION or mode not in {"password", "public-key", "combined"}: raise ValueError
            required = set(common) | {"header_auth_nonce", "header_auth"}
            if mode in {"password", "combined"}: required |= {"kdf", "opslimit", "memlimit", "salt", "wrap_nonce", "password_wrap"}
            if mode in {"public-key", "combined"}: required |= {"recipient_box_public", "sealed_wrap"}
            if set(h) != required: raise ValueError
            if type(h["file_size"]) is not int or h["file_size"] < 0 or h["chunk_size"] != CHUNK or h["chunk_count"] != (h["file_size"] + CHUNK - 1)//CHUNK: raise ValueError
            crypto._require_length(crypto._unb64(h["nonce_prefix"]), NONCE-8, "Invalid nonce")
            crypto._require_length(crypto._unb64(h["header_auth_nonce"]), NONCE, "Invalid header nonce")
            crypto._require_length(crypto._unb64(h["header_auth"]), TAG, "Invalid header authentication")
            if mode in {"password", "combined"}:
                if (h["kdf"], h["opslimit"], h["memlimit"]) != ("argon2id13", OPS, MEM): raise ValueError
                crypto._require_length(crypto._unb64(h["salt"]), pwhash.argon2id.SALTBYTES, "Invalid salt")
                crypto._require_length(crypto._unb64(h["wrap_nonce"]), NONCE, "Invalid nonce")
            if mode in {"public-key", "combined"}:
                crypto._require_length(crypto._unb64(h["recipient_box_public"]), 32, "Invalid recipient")
            return {"header": h, "raw": raw, "offset": len(MAGIC)+4+n}
    except Exception as exc:
        if isinstance(exc, crypto.CryptoError): raise
        raise crypto.CryptoError("Invalid or unsupported Sealbox v2 file") from exc


def decrypt_file(source, destination, *, recipient=None, password: str | None = None) -> None:
    meta = inspect(source); h = meta["header"]; mode = h["mode"]
    dek = None; pw_key = None; tmp = None
    try:
        if mode == "password":
            pw_key = _derive(password, crypto._unb64(h["salt"]))
            try:
                dek = bytearray(bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                    crypto._unb64(h["password_wrap"]), b"SEALBOX-FILE-V2-DEK",
                    crypto._unb64(h["wrap_nonce"]), bytes(pw_key)))
            except Exception as exc:
                raise crypto.CryptoError("Incorrect file password or damaged key envelope") from exc
        elif mode == "public-key":
            if recipient is None: raise crypto.CryptoError("This file requires a Sealbox identity")
            crypto._validate_identity(recipient)
            if crypto._unb64(h["recipient_box_public"]) != recipient.box_public:
                raise crypto.CryptoError("File is encrypted for a different identity")
            try:
                dek = bytearray(bindings.crypto_box_seal_open(crypto._unb64(h["sealed_wrap"]), recipient.box_public, recipient.box_secret))
            except Exception as exc:
                raise crypto.CryptoError("Could not unlock recipient key envelope") from exc
        elif mode == "combined":
            if recipient is None: raise crypto.CryptoError("Combined mode requires a Sealbox identity")
            crypto._validate_identity(recipient)
            if crypto._unb64(h["recipient_box_public"]) != recipient.box_public:
                raise crypto.CryptoError("File is encrypted for a different identity")
            pw_key = _derive(password, crypto._unb64(h["salt"]))
            try:
                recipient_factor = bindings.crypto_box_seal_open(crypto._unb64(h["sealed_wrap"]), recipient.box_public, recipient.box_secret)
                combined_key = hashlib.blake2b(bytes(pw_key) + recipient_factor, digest_size=32,
                                               person=b"SealboxV2Combo").digest()
                dek = bytearray(bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                    crypto._unb64(h["password_wrap"]), b"SEALBOX-FILE-V2-DEK",
                    crypto._unb64(h["wrap_nonce"]), combined_key))
            except Exception as exc:
                raise crypto.CryptoError("Both the correct file password and recipient identity are required") from exc
        if dek is None or len(dek) != 32: raise crypto.CryptoError("Invalid file key")
        core = dict(h)
        auth_nonce = crypto._unb64(core.pop("header_auth_nonce"))
        auth_tag = crypto._unb64(core.pop("header_auth"))
        core_raw = json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
        try:
            bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                auth_tag, b"SEALBOX-FILE-V2-HEADER" + core_raw, auth_nonce, bytes(dek))
        except Exception as exc:
            raise crypto.CryptoError("Encrypted file metadata authentication failed") from exc
        src, dst = os.fspath(source), os.fspath(destination)
        if os.path.abspath(src) == os.path.abspath(dst): raise crypto.CryptoError("Choose a different output file")
        digest = hashlib.blake2b(meta["raw"], digest_size=32).digest()
        with open(src, "rb") as inp, tempfile.NamedTemporaryFile("wb", dir=os.path.dirname(os.path.abspath(dst)) or ".", prefix=".sealbox-", delete=False) as out:
            tmp = out.name; os.chmod(tmp, 0o600); inp.seek(meta["offset"])
            i = 0; total = 0
            while True:
                b = inp.read(4)
                if len(b) != 4: raise crypto.CryptoError("Encrypted file is truncated")
                n = struct.unpack(">I", b)[0]
                if n == 0:
                    if inp.read(1) or i != h["chunk_count"] or total != h["file_size"]: raise crypto.CryptoError("Encrypted file is incomplete or has trailing data")
                    break
                if n < TAG+1 or n > CHUNK+TAG: raise crypto.CryptoError("Invalid encrypted chunk length")
                c = inp.read(n)
                if len(c) != n: raise crypto.CryptoError("Encrypted file is truncated")
                nonce = crypto._unb64(h["nonce_prefix"]) + struct.pack(">Q", i)
                aad = DOMAIN + digest + struct.pack(">Q", i)
                try: clear = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(c, aad, nonce, bytes(dek))
                except Exception as exc: raise crypto.CryptoError(f"Chunk {i+1} authentication failed") from exc
                expected = min(CHUNK, h["file_size"]-total)
                if expected <= 0 or len(clear) != expected: raise crypto.CryptoError("Invalid chunk sequence")
                out.write(clear); total += len(clear); i += 1
            out.flush(); os.fsync(out.fileno())
        crypto._publish_new_file(tmp, dst); tmp = None
    finally:
        if dek is not None: crypto._zero(dek)
        if pw_key is not None: crypto._zero(pw_key)
        if tmp:
            try: os.unlink(tmp)
            except OSError: pass
