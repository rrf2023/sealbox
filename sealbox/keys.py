"""OS keyring access and public contact/identity metadata management."""

from __future__ import annotations

import json
import os
import base64
import uuid
from pathlib import Path
from typing import Any

import keyring
from keyring.backends import SecretService

from .crypto import (
    IdentityKeys, generate_identity, fingerprint, _b64, _unb64, _validate_identity,
)

SERVICE = "org.sealbox.identity"
IDENTITY_USERNAME = "local-identity"
VAULT_USERNAME = "local-identity:vault"
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "sealbox"
CONTACTS_FILE = CONFIG_DIR / "contacts.json"
CONTACT_PUBLIC_FILE = CONFIG_DIR / "public-identity.json"


class KeyManagementError(RuntimeError):
    pass


_SECRET_SERVICE_BACKEND: SecretService.Keyring | None = None


def _secret_service_backend() -> SecretService.Keyring:
    """Return a verified Secret Service backend, never a plaintext fallback.

    keyring.get_keyring() may return ChainerBackend, which obscures the real
    backend and can silently select a different provider.  We deliberately
    instantiate SecretService and verify it with a short-lived round trip.
    The probe is removed even if verification fails.
    """
    global _SECRET_SERVICE_BACKEND
    if _SECRET_SERVICE_BACKEND is not None:
        return _SECRET_SERVICE_BACKEND

    probe_user = f"__sealbox_probe__:{uuid.uuid4()}"
    try:
        backend = SecretService.Keyring()
        probe_value = uuid.uuid4().hex
        backend.set_password(SERVICE, probe_user, probe_value)
        observed = backend.get_password(SERVICE, probe_user)
        if observed != probe_value:
            raise RuntimeError("Secret Service probe returned an unexpected value")
        backend.delete_password(SERVICE, probe_user)
        _SECRET_SERVICE_BACKEND = backend
        return backend
    except Exception as exc:
        try:
            if "backend" in locals():
                backend.delete_password(SERVICE, probe_user)
        except Exception:
            pass
        # Keep the underlying exception available for diagnostics, but never
        # include secret values or offer an insecure storage fallback.
        raise KeyManagementError(
            f"Cannot access GNOME Keyring (Secret Service): {type(exc).__name__}: {exc}"
        ) from exc


def check_secure_keyring() -> None:
    """Verify that the explicit Secret Service backend is reachable."""
    _secret_service_backend()


def generate_and_store_identity() -> IdentityKeys:
    check_secure_keyring()
    identity = generate_identity()
    store_identity(identity)
    return identity


def store_identity(identity: IdentityKeys) -> None:
    """Store the identity as one atomic Secret Service item.

    Keeping all key material in one item prevents partially-written identities.
    The Secret Service collection is the OS-protected storage layer; the next
    security milestone adds the independent Sealbox master-password vault.
    """
    check_secure_keyring()
    payload = {
        "version": 1,
        "identity_id": identity.identity_id,
        "box_public": _b64(identity.box_public),
        "box_secret": _b64(identity.box_secret),
        "sign_public": _b64(identity.sign_public),
        "sign_secret": _b64(identity.sign_secret),
    }
    try:
        _secret_service_backend().set_password(
            SERVICE, f"{IDENTITY_USERNAME}:identity", json.dumps(payload, separators=(",", ":"), sort_keys=True)
        )
        # Remove legacy split records only after the consolidated item exists.
        for suffix in ("id", "box_public", "box_secret", "sign_public", "sign_secret"):
            try:
                _secret_service_backend().delete_password(SERVICE, f"{IDENTITY_USERNAME}:{suffix}")
            except keyring.errors.PasswordDeleteError:
                pass
    except Exception as exc:
        raise KeyManagementError("Could not store identity in GNOME Keyring") from exc


def load_identity() -> IdentityKeys | None:
    check_secure_keyring()
    backend = _secret_service_backend()
    try:
        serialized = backend.get_password(SERVICE, f"{IDENTITY_USERNAME}:identity")
        if serialized:
            raw = json.loads(serialized)
            if set(raw) != {"version", "identity_id", "box_public", "box_secret", "sign_public", "sign_secret"} or raw["version"] != 1:
                raise ValueError("Invalid stored identity record")
            identity = IdentityKeys(
                str(__import__("uuid").UUID(raw["identity_id"])),
                _unb64(raw["box_public"]), _unb64(raw["box_secret"]),
                _unb64(raw["sign_public"]), _unb64(raw["sign_secret"]),
            )
            # Validate algorithm-specific lengths and public/private key pairs.
            # X25519 keys are 32 bytes; Ed25519 secret keys are 64 bytes.
            _validate_identity(identity)
            return identity

        # Backward compatibility with 1.0.1's five-item identity layout.
        identity_id = backend.get_password(SERVICE, f"{IDENTITY_USERNAME}:id")
        if not identity_id:
            return None
        box_public = _unb64(backend.get_password(SERVICE, f"{IDENTITY_USERNAME}:box_public") or "")
        box_secret = _unb64(backend.get_password(SERVICE, f"{IDENTITY_USERNAME}:box_secret") or "")
        sign_public = _unb64(backend.get_password(SERVICE, f"{IDENTITY_USERNAME}:sign_public") or "")
        sign_secret = _unb64(backend.get_password(SERVICE, f"{IDENTITY_USERNAME}:sign_secret") or "")
        identity = IdentityKeys(str(__import__("uuid").UUID(identity_id)), box_public, box_secret, sign_public, sign_secret)
        _validate_identity(identity)
        return identity
    except Exception as exc:
        raise KeyManagementError(f"Could not read identity from GNOME Keyring: {type(exc).__name__}: {exc}") from exc


def remove_identity() -> None:
    check_secure_keyring()
    for suffix in ("identity", "id", "box_public", "box_secret", "sign_public", "sign_secret", "vault"):
        try:
            _secret_service_backend().delete_password(SERVICE, f"{IDENTITY_USERNAME}:{suffix}")
        except keyring.errors.PasswordDeleteError:
            pass
        except Exception as exc:
            raise KeyManagementError("Could not remove the identity from GNOME Keyring") from exc



def has_identity_vault() -> bool:
    check_secure_keyring()
    try:
        return _secret_service_backend().get_password(SERVICE, VAULT_USERNAME) is not None
    except Exception as exc:
        raise KeyManagementError("Could not inspect encrypted identity vault") from exc


def store_identity_vault(identity: IdentityKeys, passphrase: str, *, remove_legacy: bool = True) -> None:
    """Store identity only as an Argon2id/XChaCha20-Poly1305 encrypted vault.

    The encrypted vault is written and read back before any legacy plaintext
    keyring item is removed, making migration fail-safe.
    """
    check_secure_keyring()
    from .crypto import export_identity_backup
    try:
        encrypted = export_identity_backup(identity, passphrase).decode("utf-8")
        backend = _secret_service_backend()
        backend.set_password(SERVICE, VAULT_USERNAME, encrypted)
        observed = backend.get_password(SERVICE, VAULT_USERNAME)
        if observed != encrypted:
            raise RuntimeError("Vault read-back verification failed")
        # Validate the just-written vault before deleting the legacy record.
        from .crypto import import_identity_backup
        restored = import_identity_backup(observed.encode("utf-8"), passphrase)
        if restored != identity:
            raise RuntimeError("Vault identity verification failed")
        if remove_legacy:
            for suffix in ("identity", "id", "box_public", "box_secret", "sign_public", "sign_secret"):
                try:
                    backend.delete_password(SERVICE, f"{IDENTITY_USERNAME}:{suffix}")
                except keyring.errors.PasswordDeleteError:
                    pass
    except Exception as exc:
        raise KeyManagementError(f"Could not safely create the encrypted identity vault ({type(exc).__name__}: {exc})") from exc


def load_identity_vault(passphrase: str) -> IdentityKeys:
    check_secure_keyring()
    try:
        encrypted = _secret_service_backend().get_password(SERVICE, VAULT_USERNAME)
        if encrypted is None:
            raise KeyManagementError("No encrypted identity vault exists")
        from .crypto import import_identity_backup
        return import_identity_backup(encrypted.encode("utf-8"), passphrase)
    except KeyManagementError:
        raise
    except Exception as exc:
        raise KeyManagementError("Could not unlock encrypted identity vault") from exc


def change_identity_vault_password(old_passphrase: str, new_passphrase: str) -> IdentityKeys:
    """Re-encrypt the identity vault under a new master password."""
    identity = load_identity_vault(old_passphrase)
    store_identity_vault(identity, new_passphrase, remove_legacy=False)
    return identity


def remove_legacy_identity() -> None:
    check_secure_keyring()
    backend = _secret_service_backend()
    for suffix in ("identity", "id", "box_public", "box_secret", "sign_public", "sign_secret"):
        try:
            backend.delete_password(SERVICE, f"{IDENTITY_USERNAME}:{suffix}")
        except keyring.errors.PasswordDeleteError:
            pass


def public_identity_bundle(identity: IdentityKeys) -> dict[str, Any]:
    return {
        "format": "sealbox-public-identity",
        "version": 1,
        "identity_id": identity.identity_id,
        "box_public": _b64(identity.box_public),
        "ed25519_public": _b64(identity.sign_public),
        "fingerprint": fingerprint(identity.box_public, identity.sign_public),
    }


def export_public_identity(identity: IdentityKeys) -> bytes:
    return (json.dumps(public_identity_bundle(identity), separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")


def import_public_identity(data: bytes) -> dict[str, Any]:
    if len(data) > 1024 * 1024:
        raise KeyManagementError("Invalid public identity")
    try:
        raw = json.loads(data.decode("utf-8"))
        if set(raw) != {"format", "version", "identity_id", "box_public", "ed25519_public", "fingerprint"}:
            raise ValueError
        if raw["format"] != "sealbox-public-identity" or raw["version"] != 1:
            raise ValueError
        import uuid
        identity_id = str(uuid.UUID(raw["identity_id"]))
        box = _unb64(raw["box_public"])
        signing = _unb64(raw["ed25519_public"])
        if len(box) != 32 or len(signing) != 32:
            raise ValueError
        calculated = fingerprint(box, signing)
        if raw["fingerprint"] != calculated:
            raise KeyManagementError("Public identity fingerprint mismatch")
        return {"identity_id": identity_id, "box_public": box, "ed25519_public": signing,
                "fingerprint": calculated}
    except KeyManagementError:
        raise
    except Exception as exc:
        raise KeyManagementError("Invalid public identity") from exc


def _read_contacts() -> dict[str, Any]:
    if not CONTACTS_FILE.exists():
        return {"contacts": []}
    try:
        raw = json.loads(CONTACTS_FILE.read_text(encoding="utf-8"))
        if set(raw) != {"contacts"} or not isinstance(raw["contacts"], list):
            raise ValueError
        return raw
    except Exception as exc:
        raise KeyManagementError("Could not read contact metadata") from exc


def save_contacts(contacts: list[dict[str, Any]]) -> None:
    CONTACTS_FILE.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    temporary = CONTACTS_FILE.with_suffix(".tmp")
    serializable = []
    for contact in contacts:
        item = dict(contact)
        if isinstance(item.get("box_public"), bytes):
            item["box_public"] = _b64(item["box_public"])
        if isinstance(item.get("ed25519_public"), bytes):
            item["ed25519_public"] = _b64(item["ed25519_public"])
        serializable.append(item)
    data = {"contacts": serializable}
    temporary.write_text(json.dumps(data, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, CONTACTS_FILE)


def list_contacts() -> list[dict[str, Any]]:
    contacts = _read_contacts()["contacts"]
    for contact in contacts:
        if isinstance(contact.get("box_public"), str):
            contact["box_public"] = _unb64(contact["box_public"])
        if isinstance(contact.get("ed25519_public"), str):
            contact["ed25519_public"] = _unb64(contact["ed25519_public"])
    return contacts


def get_contact(identity_id: str) -> dict[str, Any] | None:
    for contact in list_contacts():
        if contact.get("identity_id") == identity_id:
            return contact
    return None


def add_or_replace_contact(contact: dict[str, Any], accept_changed: bool = False) -> str:
    contacts = list_contacts()
    existing = get_contact(contact["identity_id"])
    if existing:
        old_pair = (existing["box_public"], existing["ed25519_public"])
        new_pair = (contact["box_public"], contact["ed25519_public"])
        if old_pair != new_pair:
            if not accept_changed:
                return "changed"
            contact["verified"] = True
        else:
            contact["verified"] = bool(existing.get("verified", False))
        contacts = [c for c in contacts if c.get("identity_id") != contact["identity_id"]]
    contacts.append(contact)
    save_contacts(contacts)
    return "ok"


def remove_contact(identity_id: str) -> None:
    save_contacts([c for c in list_contacts() if c.get("identity_id") != identity_id])
