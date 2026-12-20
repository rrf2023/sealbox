import uuid
import pytest

from sealbox import crypto


def test_encrypt_decrypt_unicode_and_emoji():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    text = "Hello from Sealbox — 你好 🧩"
    message = crypto.encrypt_and_sign(text, alice, bob.box_public)
    crypto.verify_message(message, alice.box_public, alice.sign_public)
    assert crypto.decrypt_message(message, bob) == text


def test_one_megabyte_message():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    text = "A" * (1024 * 1024)
    message = crypto.encrypt_and_sign(text, alice, bob.box_public)
    crypto.verify_message(message, alice.box_public, alice.sign_public)
    assert len(crypto.decrypt_message(message, bob)) == 1024 * 1024


def test_wrong_recipient_fails_before_plaintext():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    eve = crypto.generate_identity()
    message = crypto.encrypt_and_sign("secret", alice, bob.box_public)
    crypto.verify_message(message, alice.box_public, alice.sign_public)
    with pytest.raises(crypto.CryptoError, match="another identity"):
        crypto.decrypt_message(message, eve)


def test_ciphertext_tamper_fails_authenticated_decryption():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    message = crypto.encrypt_and_sign("secret", alice, bob.box_public)
    tampered = crypto.SignedMessage(message.sender_id, message.sender_box_public,
        message.sender_sign_public, message.recipient_box_public, message.nonce,
        bytes([message.ciphertext[0] ^ 1]) + message.ciphertext[1:], message.signature)
    crypto.verify_message(tampered, alice.box_public, alice.sign_public)
    with pytest.raises(crypto.CryptoError, match="decryption"):
        crypto.decrypt_message(tampered, bob)


def test_invalid_signature_rejected_before_decryption():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    message = crypto.encrypt_and_sign("secret", alice, bob.box_public)
    bad = crypto.SignedMessage(*message.__dict__.values()) if hasattr(message, "__dict__") else message
    bad_signature = bytes([message.signature[0] ^ 1]) + message.signature[1:]
    bad = crypto.SignedMessage(message.sender_id, message.sender_box_public,
        message.sender_sign_public, message.recipient_box_public, message.nonce,
        message.ciphertext, bad_signature)
    with pytest.raises(crypto.CryptoError, match="Invalid signature"):
        crypto.verify_message(bad, alice.box_public, alice.sign_public)


def test_missing_signature_shape_rejected():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    message = crypto.encrypt_and_sign("secret", alice, bob.box_public)
    missing = crypto.SignedMessage(message.sender_id, message.sender_box_public,
        message.sender_sign_public, message.recipient_box_public, message.nonce,
        message.ciphertext, b"")
    with pytest.raises(crypto.CryptoError, match="Invalid signature"):
        crypto.verify_message(missing, alice.box_public, alice.sign_public)


def test_sender_key_pair_must_match_pin():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    message = crypto.encrypt_and_sign("secret", alice, bob.box_public)
    eve = crypto.generate_identity()
    with pytest.raises(crypto.CryptoError, match="changed"):
        crypto.verify_message(message, eve.box_public, eve.sign_public)


def test_backup_passphrase_and_corruption():
    identity = crypto.generate_identity()
    with pytest.raises(crypto.CryptoError, match="12 characters"):
        crypto.export_identity_backup(identity, "12345678901")
    data = crypto.export_identity_backup(identity, "twelvechars!")
    restored = crypto.import_identity_backup(data, "twelvechars!")
    assert restored == identity
    corrupted = data[:-2] + b"xx"
    with pytest.raises(crypto.CryptoError):
        crypto.import_identity_backup(corrupted, "twelvechars!")


def test_encrypt_to_self_round_trip():
    identity = crypto.generate_identity()
    message = crypto.encrypt_and_sign("private note", identity, identity.box_public)
    crypto.verify_message(message, identity.box_public, identity.sign_public)
    assert crypto.decrypt_message(message, identity) == "private note"
