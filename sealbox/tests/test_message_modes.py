import json

import pytest
from nacl import bindings

from sealbox import crypto, message_modes


def test_password_message_round_trip_unicode_and_empty():
    for text in ("Hello, Sealbox — 你好 🧩", ""):
        armored = message_modes.encrypt_message(text, "password", password="correct horse battery staple")
        assert message_modes.inspect_message(armored)["header"]["mode"] == "password"
        assert message_modes.decrypt_message(armored, "correct horse battery staple") == text


def test_password_message_wrong_password_rejected():
    armored = message_modes.encrypt_message("secret", "password", password="correct horse battery staple")
    with pytest.raises(crypto.CryptoError, match="Incorrect password"):
        message_modes.decrypt_message(armored, "wrong password value")


def test_password_message_tampering_rejected():
    armored = message_modes.encrypt_message("secret", "password", password="correct horse battery staple")
    lines = armored.splitlines()
    envelope = json.loads(lines[1])
    raw = bytearray(__import__("base64").b64decode(envelope["ciphertext"]))
    raw[0] ^= 1
    envelope["ciphertext"] = __import__("base64").b64encode(raw).decode("ascii")
    lines[1] = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
    with pytest.raises(crypto.CryptoError, match="Incorrect password"):
        message_modes.decrypt_message("\n".join(lines), "correct horse battery staple")


def test_combined_message_requires_both_factors():
    sender = crypto.generate_identity()
    recipient = crypto.generate_identity()
    other = crypto.generate_identity()
    armored = message_modes.encrypt_message(
        "combined secret", "combined", password="correct horse battery staple",
        recipient_public=recipient.box_public,
    )
    with pytest.raises(crypto.CryptoError, match="requires the recipient"):
        message_modes.decrypt_message(armored, "correct horse battery staple")
    with pytest.raises(crypto.CryptoError, match="another identity"):
        message_modes.decrypt_message(armored, "correct horse battery staple", other)
    with pytest.raises(crypto.CryptoError, match="Incorrect password"):
        message_modes.decrypt_message(armored, "wrong password value", recipient)
    assert message_modes.decrypt_message(armored, "correct horse battery staple", recipient) == "combined secret"


def test_combined_message_rejects_wrong_recipient_password_even_with_correct_identity():
    recipient = crypto.generate_identity()
    armored = message_modes.encrypt_message(
        "secret", "combined", password="correct horse battery staple",
        recipient_public=recipient.box_public,
    )
    with pytest.raises(crypto.CryptoError):
        message_modes.decrypt_message(armored, "not the correct password", recipient)


def test_password_minimum_length_and_invalid_mode():
    with pytest.raises(crypto.CryptoError, match="12 characters"):
        message_modes.encrypt_message("x", "password", password="short")
    with pytest.raises(crypto.CryptoError, match="Unsupported"):
        message_modes.encrypt_message("x", "public-key", password="correct horse battery staple")


def test_malformed_or_truncated_v2_message_rejected():
    with pytest.raises(crypto.CryptoError, match="Invalid or truncated"):
        message_modes.inspect_message(message_modes.BEGIN + "\n{}")


def test_v2_message_rejects_duplicate_json_fields():
    armored = message_modes.encrypt_message(
        "secret", "password", password="correct horse battery staple")
    lines = armored.splitlines()
    lines[1] = lines[1].replace('"version":2', '"version":2,"version":2', 1)
    with pytest.raises(crypto.CryptoError, match="Invalid or unsupported"):
        message_modes.inspect_message("\n".join(lines))


def test_v2_message_rejects_non_string_password_cleanly():
    with pytest.raises(crypto.CryptoError, match="12 characters"):
        message_modes.encrypt_message("secret", "password", password=None)
