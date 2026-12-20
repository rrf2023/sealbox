from pathlib import Path
import pytest
from sealbox import crypto
from sealbox import file_modes

@pytest.mark.parametrize('mode', ['password', 'public-key', 'combined'])
@pytest.mark.parametrize('payload', [b'', b'hello', b'A' * (file_modes.CHUNK + 123)])
def test_mode_roundtrip(tmp_path: Path, mode, payload):
    recipient = crypto.generate_identity()
    source, encrypted, recovered = (tmp_path/'input.bin', tmp_path/'input.sb2', tmp_path/'output.bin')
    source.write_bytes(payload)
    kwargs = {'recipient_public': recipient.box_public if mode != 'password' else None,
              'password': 'correct horse battery staple' if mode != 'public-key' else None}
    file_modes.encrypt_file(source, encrypted, mode, **kwargs)
    file_modes.decrypt_file(encrypted, recovered,
        recipient=recipient if mode != 'password' else None,
        password=kwargs['password'])
    assert recovered.read_bytes() == payload


def test_wrong_password_rejected_without_output(tmp_path):
    source, encrypted, recovered = tmp_path/'in', tmp_path/'enc', tmp_path/'out'
    source.write_bytes(b'secret')
    file_modes.encrypt_file(source, encrypted, 'password', password='correct horse battery staple')
    with pytest.raises(crypto.CryptoError):
        file_modes.decrypt_file(encrypted, recovered, password='wrong password long')
    assert not recovered.exists()


def test_combined_requires_both_factors(tmp_path):
    recipient = crypto.generate_identity(); wrong = crypto.generate_identity()
    source, encrypted, out = tmp_path/'in', tmp_path/'enc', tmp_path/'out'
    source.write_bytes(b'secret')
    file_modes.encrypt_file(source, encrypted, 'combined', recipient_public=recipient.box_public,
                            password='correct horse battery staple')
    with pytest.raises(crypto.CryptoError):
        file_modes.decrypt_file(encrypted, out, recipient=wrong, password='correct horse battery staple')
    assert not out.exists()
    with pytest.raises(crypto.CryptoError):
        file_modes.decrypt_file(encrypted, out, recipient=recipient, password='wrong password long')
    assert not out.exists()


def test_tamper_detected(tmp_path):
    source, encrypted, out = tmp_path/'in', tmp_path/'enc', tmp_path/'out'
    source.write_bytes(b'Z' * 10000)
    file_modes.encrypt_file(source, encrypted, 'password', password='correct horse battery staple')
    raw = bytearray(encrypted.read_bytes()); raw[-8] ^= 1; encrypted.write_bytes(raw)
    with pytest.raises(crypto.CryptoError):
        file_modes.decrypt_file(encrypted, out, password='correct horse battery staple')
    assert not out.exists()


def test_empty_file_header_authentication(tmp_path):
    source, encrypted, recovered = tmp_path/'empty', tmp_path/'empty.sb2', tmp_path/'out'
    source.write_bytes(b'')
    file_modes.encrypt_file(source, encrypted, 'password', password='correct horse battery staple')
    raw = bytearray(encrypted.read_bytes())
    # Change a byte in the JSON header without touching its length.
    raw[len(file_modes.MAGIC) + 4 + 10] ^= 1
    encrypted.write_bytes(raw)
    with pytest.raises(crypto.CryptoError):
        file_modes.decrypt_file(encrypted, recovered, password='correct horse battery staple')
    assert not recovered.exists()
