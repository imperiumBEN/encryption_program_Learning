"""Unit tests for UTF-8 and Base64 armor serialization helpers."""

import pytest

from apsogos.core.armour import (
    armor_bytes,
    bytes_to_text,
    text_to_bytes,
    unarmor_bytes,
)
from apsogos.core.exceptions import CorruptedCiphertextError


@pytest.mark.parametrize(
    "sample",
    [
        "",
        "Hello, Apsogos!",
        "Line 1\nLine 2\tTabbed",
        "Unicode & Emojis: 🔐🔑 Nigeria 🇳🇬",
    ],
)
def test_full_armor_round_trip(sample: str) -> None:
    """A test function"""
    raw = text_to_bytes(sample)
    assert isinstance(raw, bytes)

    armored = armor_bytes(raw)
    assert isinstance(armored, str)

    # Simulate surrounding whitespace from terminal copy-paste
    unarmored = unarmor_bytes(f"  {armored}\n")
    assert unarmored == raw

    restored = bytes_to_text(unarmored)
    assert restored == sample


def test_corrupted_base64_raises_domain_error() -> None:
    """A test function for corrupted cipher"""
    with pytest.raises(CorruptedCiphertextError):
        unarmor_bytes("not-valid-base64!!!")


def test_invalid_utf8_bytes_raise_domain_error() -> None:
    """A test case for invalid bytes"""
    with pytest.raises(CorruptedCiphertextError):
        bytes_to_text(b"\xff\xfe\xfd")


def test_type_guards_raise_type_error() -> None:
    """A test function that catches typeerror"""
    with pytest.raises(TypeError):
        text_to_bytes(b"already-bytes")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        bytes_to_text("already-str")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        armor_bytes("not-bytes")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        unarmor_bytes(b"not-str")  # type: ignore[arg-type]
