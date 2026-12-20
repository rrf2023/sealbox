import json
from pathlib import Path

import pytest

from sealbox import crypto, keys


def test_public_export_import_round_trip(tmp_path):
    identity = crypto.generate_identity()
    public = keys.export_public_identity(identity)
    imported = keys.import_public_identity(public)
    assert imported["identity_id"] == identity.identity_id
    assert imported["box_public"] == identity.box_public
    assert imported["ed25519_public"] == identity.sign_public


def test_contact_pinning_and_changed_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(keys, "CONTACTS_FILE", tmp_path / "contacts.json")
    first = crypto.generate_identity()
    contact = {
        "name": "Alice", "identity_id": first.identity_id,
        "box_public": first.box_public, "ed25519_public": first.sign_public,
        "fingerprint": crypto.fingerprint(first.box_public, first.sign_public),
        "verified": True,
    }
    assert keys.add_or_replace_contact(contact) == "ok"
    replacement = crypto.generate_identity(identity_id=first.identity_id)
    changed = {
        "name": "Alice", "identity_id": replacement.identity_id,
        "box_public": replacement.box_public, "ed25519_public": replacement.sign_public,
        "fingerprint": crypto.fingerprint(replacement.box_public, replacement.sign_public),
        "verified": False,
    }
    assert keys.add_or_replace_contact(changed) == "changed"
    assert keys.get_contact(first.identity_id)["fingerprint"] == contact["fingerprint"]
    assert keys.add_or_replace_contact(changed, accept_changed=True) == "ok"
    assert keys.get_contact(first.identity_id)["fingerprint"] == changed["fingerprint"]


def test_private_material_not_in_contact_json(tmp_path, monkeypatch):
    monkeypatch.setattr(keys, "CONTACTS_FILE", tmp_path / "contacts.json")
    identity = crypto.generate_identity()
    contact = {
        "name": "Bob", "identity_id": identity.identity_id,
        "box_public": identity.box_public, "ed25519_public": identity.sign_public,
        "fingerprint": crypto.fingerprint(identity.box_public, identity.sign_public),
        "verified": True,
    }
    keys.save_contacts([contact])
    text = keys.CONTACTS_FILE.read_text()
    assert crypto._b64(identity.box_secret) not in text
    assert crypto._b64(identity.sign_secret) not in text


def test_public_identity_rejects_wrong_fingerprint():
    identity = crypto.generate_identity()
    raw = json.loads(keys.export_public_identity(identity))
    raw["fingerprint"] = "0" * 64
    with pytest.raises(keys.KeyManagementError, match="fingerprint mismatch"):
        keys.import_public_identity(json.dumps(raw).encode())


def test_in_memory_keyring_store(monkeypatch):
    values = {}

    class FakeSecretService:
        def set_password(self, service, user, value):
            values[(service, user)] = value

        def get_password(self, service, user):
            return values.get((service, user))

        def delete_password(self, service, user):
            values.pop((service, user), None)

    backend = FakeSecretService()
    monkeypatch.setattr(keys, "_secret_service_backend", lambda: backend)
    monkeypatch.setattr(keys, "check_secure_keyring", lambda: None)
    identity = crypto.generate_identity()
    keys.store_identity(identity)
    loaded = keys.load_identity()
    assert loaded == identity
    keys.remove_identity()
    assert keys.load_identity() is None


def test_secret_service_backend_is_explicit(monkeypatch):
    class FakeBackend:
        def __init__(self):
            self.items = {}
        def set_password(self, service, username, value):
            self.items[(service, username)] = value
        def get_password(self, service, username):
            return self.items.get((service, username))
        def delete_password(self, service, username):
            self.items.pop((service, username), None)

    class FakeSecretService:
        Keyring = lambda: FakeBackend()

    monkeypatch.setattr(keys, "SecretService", FakeSecretService)
    monkeypatch.setattr(keys, "_SECRET_SERVICE_BACKEND", None)
    backend = keys._secret_service_backend()
    assert isinstance(backend, FakeBackend)


def test_unavailable_keyring_refuses(monkeypatch):
    def unavailable():
        raise keys.KeyManagementError("Secure keyring is unavailable")
    monkeypatch.setattr(keys, "check_secure_keyring", unavailable)
    with pytest.raises(keys.KeyManagementError):
        keys.generate_and_store_identity()


def test_load_identity_accepts_valid_ed25519_secret_key(monkeypatch):
    values = {}

    class FakeSecretService:
        def set_password(self, service, user, value):
            values[(service, user)] = value

        def get_password(self, service, user):
            return values.get((service, user))

        def delete_password(self, service, user):
            values.pop((service, user), None)

    backend = FakeSecretService()
    monkeypatch.setattr(keys, "_secret_service_backend", lambda: backend)
    monkeypatch.setattr(keys, "check_secure_keyring", lambda: None)
    identity = crypto.generate_identity()
    keys.store_identity(identity)

    loaded = keys.load_identity()
    assert loaded == identity
    assert len(loaded.sign_secret) == 64


def test_load_identity_rejects_mismatched_keypair(monkeypatch):
    values = {}

    class FakeSecretService:
        def set_password(self, service, user, value):
            values[(service, user)] = value

        def get_password(self, service, user):
            return values.get((service, user))

        def delete_password(self, service, user):
            values.pop((service, user), None)

    backend = FakeSecretService()
    monkeypatch.setattr(keys, "_secret_service_backend", lambda: backend)
    monkeypatch.setattr(keys, "check_secure_keyring", lambda: None)
    identity = crypto.generate_identity()
    other = crypto.generate_identity()
    tampered = crypto.IdentityKeys(
        identity.identity_id,
        identity.box_public,
        other.box_secret,
        identity.sign_public,
        identity.sign_secret,
    )
    keys.store_identity(tampered)

    with pytest.raises(keys.KeyManagementError, match="Invalid identity key material"):
        keys.load_identity()


def test_encrypted_vault_migration_is_verified_before_legacy_removal(monkeypatch):
    values = {}
    class FakeBackend:
        def set_password(self, service, username, value): values[(service, username)] = value
        def get_password(self, service, username): return values.get((service, username))
        def delete_password(self, service, username): values.pop((service, username), None)
    backend = FakeBackend()
    monkeypatch.setattr(keys, "_secret_service_backend", lambda: backend)
    monkeypatch.setattr(keys, "check_secure_keyring", lambda: None)
    identity = crypto.generate_identity()
    keys.store_identity(identity)
    keys.store_identity_vault(identity, "correct horse battery staple", remove_legacy=True)
    assert (keys.SERVICE, keys.VAULT_USERNAME) in values
    assert (keys.SERVICE, f"{keys.IDENTITY_USERNAME}:identity") not in values
    assert keys.load_identity_vault("correct horse battery staple") == identity
    with pytest.raises(keys.KeyManagementError):
        keys.load_identity_vault("incorrect password long")


def test_change_vault_password_keeps_identity(monkeypatch):
    values = {}
    class FakeBackend:
        def set_password(self, service, username, value): values[(service, username)] = value
        def get_password(self, service, username): return values.get((service, username))
        def delete_password(self, service, username): values.pop((service, username), None)
    backend = FakeBackend()
    monkeypatch.setattr(keys, "_secret_service_backend", lambda: backend)
    monkeypatch.setattr(keys, "check_secure_keyring", lambda: None)
    identity = crypto.generate_identity()
    keys.store_identity_vault(identity, "first password phrase", remove_legacy=False)
    assert keys.change_identity_vault_password("first password phrase", "second password phrase") == identity
    with pytest.raises(keys.KeyManagementError):
        keys.load_identity_vault("first password phrase")
    assert keys.load_identity_vault("second password phrase") == identity
