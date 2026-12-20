import pytest

from sealbox import armor, crypto


def make_message():
    alice = crypto.generate_identity()
    bob = crypto.generate_identity()
    return crypto.encrypt_and_sign("hello", alice, bob.box_public)


def test_valid_round_trip():
    message = make_message()
    decoded = armor.decode_message(armor.encode_message(message))
    assert decoded == message


def test_not_sealbox():
    with pytest.raises(armor.ArmorError, match="Not a Sealbox message"):
        armor.decode_message("hello")


def test_truncated():
    message = armor.encode_message(make_message())
    with pytest.raises(armor.ArmorError, match="Truncated armor"):
        armor.decode_message(message.replace("-----END", "-----NO"))


def test_duplicate_header():
    message = armor.encode_message(make_message()).replace("mode=keypair\n", "mode=keypair\nmode=keypair\n")
    with pytest.raises(armor.ArmorError, match="Malformed header"):
        armor.decode_message(message)


def test_missing_signature():
    message = armor.encode_message(make_message()).replace("signature=", "sig=")
    with pytest.raises(armor.ArmorError, match="Missing signature|Malformed header"):
        armor.decode_message(message)


def test_unsupported_version():
    message = armor.encode_message(make_message()).replace("version=1", "version=2")
    with pytest.raises(armor.ArmorError, match="Unsupported version"):
        armor.decode_message(message)


def test_invalid_base64():
    message = armor.encode_message(make_message()).replace("nonce=", "nonce=%%%", 1)
    with pytest.raises(armor.ArmorError, match="Invalid base64"):
        armor.decode_message(message)


def test_empty_ciphertext():
    message = armor.encode_message(make_message())
    before = message[:message.rfind("\n", 0, message.rfind("-----END"))]
    text = before + "\n\n-----END SEALBOX MESSAGE-----"
    with pytest.raises(armor.ArmorError, match="Empty ciphertext"):
        armor.decode_message(text)
