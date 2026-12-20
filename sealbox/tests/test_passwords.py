import string

import pytest

from sealbox.passwords import SYMBOLS, generate_password


def test_generator_length_and_all_selected_classes():
    password = generate_password(48)
    assert len(password) == 48
    assert any(c in string.ascii_lowercase for c in password)
    assert any(c in string.ascii_uppercase for c in password)
    assert any(c in string.digits for c in password)
    assert any(c in SYMBOLS for c in password)


def test_generator_respects_selected_classes():
    password = generate_password(32, lowercase=False, uppercase=True, digits=True, symbols=False)
    assert len(password) == 32
    assert all(c in string.ascii_uppercase + string.digits for c in password)
    assert any(c in string.ascii_uppercase for c in password)
    assert any(c in string.digits for c in password)


def test_generator_rejects_no_classes():
    with pytest.raises(ValueError, match="at least one"):
        generate_password(20, lowercase=False, uppercase=False, digits=False, symbols=False)


@pytest.mark.parametrize("length", [0, 11, 129, True])
def test_generator_rejects_invalid_length(length):
    with pytest.raises(ValueError, match="between 12 and 128"):
        generate_password(length)
