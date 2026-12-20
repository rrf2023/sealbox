from pathlib import Path

import pytest

from sealbox import crypto


def _roundtrip(tmp_path: Path, payload: bytes):
    sender = crypto.generate_identity()
    recipient = crypto.generate_identity()
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "source.bin.sealbox"
    recovered = tmp_path / "recovered.bin"
    source.write_bytes(payload)

    crypto.encrypt_file(source, encrypted, sender, recipient.box_public)
    metadata = crypto.inspect_file_header(encrypted)
    assert metadata["header"]["sender_id"] == sender.identity_id
    crypto.decrypt_file(encrypted, recovered, recipient, sender.box_public, sender.sign_public)
    assert recovered.read_bytes() == payload
    return sender, recipient, source, encrypted, recovered


def test_file_roundtrip_empty(tmp_path):
    _roundtrip(tmp_path, b"")


def test_file_roundtrip_multiple_chunks(tmp_path):
    payload = bytes(range(256)) * (crypto.FILE_CHUNK_SIZE // 256 + 2)
    _roundtrip(tmp_path, payload)


def test_wrong_recipient_is_rejected(tmp_path):
    sender = crypto.generate_identity()
    recipient = crypto.generate_identity()
    wrong_recipient = crypto.generate_identity()
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "source.bin.sealbox"
    source.write_bytes(b"private data")
    crypto.encrypt_file(source, encrypted, sender, recipient.box_public)
    with pytest.raises(crypto.CryptoError, match="different identity"):
        crypto.decrypt_file(encrypted, tmp_path / "out.bin", wrong_recipient, sender.box_public, sender.sign_public)


def test_tampered_chunk_is_rejected_and_no_output_left(tmp_path):
    sender, recipient, source, encrypted, recovered = _roundtrip(tmp_path, b"A" * 10000)
    recovered.unlink()
    raw = bytearray(encrypted.read_bytes())
    raw[-10] ^= 0x01
    encrypted.write_bytes(raw)
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_file(encrypted, recovered, recipient, sender.box_public, sender.sign_public)
    assert not recovered.exists()
    assert not list(tmp_path.glob(".sealbox-*"))


def test_truncated_file_is_rejected(tmp_path):
    sender, recipient, source, encrypted, recovered = _roundtrip(tmp_path, b"B" * 10000)
    recovered.unlink()
    encrypted.write_bytes(encrypted.read_bytes()[:-4])
    with pytest.raises(crypto.CryptoError, match="truncated|end marker"):
        crypto.decrypt_file(encrypted, recovered, recipient, sender.box_public, sender.sign_public)
    assert not recovered.exists()


def test_existing_destination_is_never_overwritten(tmp_path):
    sender = crypto.generate_identity()
    recipient = crypto.generate_identity()
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.sealbox"
    source.write_bytes(b"secret")
    encrypted.write_bytes(b"do not overwrite")
    with pytest.raises(crypto.CryptoError, match="already exists"):
        crypto.encrypt_file(source, encrypted, sender, recipient.box_public)
    assert encrypted.read_bytes() == b"do not overwrite"


def test_boundary_truncation_cannot_be_relabelled_as_end_of_file(tmp_path):
    sender = crypto.generate_identity()
    recipient = crypto.generate_identity()
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "source.bin.sealbox"
    recovered = tmp_path / "recovered.bin"
    source.write_bytes(b"Z" * (crypto.FILE_CHUNK_SIZE + 100))
    crypto.encrypt_file(source, encrypted, sender, recipient.box_public)

    metadata = crypto.inspect_file_header(encrypted)
    second_record = len(crypto.FILE_MAGIC) + 4 + len(metadata["header_bytes"]) + crypto.SIGNATURE_BYTES
    raw = encrypted.read_bytes()
    first_length = int.from_bytes(raw[second_record:second_record + 4], "big")
    second_record += 4 + first_length + crypto.SIGNATURE_BYTES
    # Remove the second authenticated chunk, then insert a syntactically valid
    # end marker. The signed file_size/chunk_count must still reject truncation.
    encrypted.write_bytes(raw[:second_record] + b"\x00\x00\x00\x00")

    with pytest.raises(crypto.CryptoError, match="truncated|incomplete"):
        crypto.decrypt_file(encrypted, recovered, recipient, sender.box_public, sender.sign_public)
    assert not recovered.exists()
