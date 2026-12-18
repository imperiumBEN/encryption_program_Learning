"""Unit tests for EncryptionProtocol and ProtocolRegistry."""

import pytest

from apsogos.core.exceptions import InvalidKeyError, UnknownProtocolError
from apsogos.core.protocol import EncryptionProtocol, ProtocolRegistry


class DummyCipher(EncryptionProtocol):
    """Minimal concrete cipher used solely to test the protocol contract."""

    def __init__(self, slug: str = "dummy") -> None:
        self._slug = slug

    @property
    def name(self) -> str:
        return self._slug

    def encrypt(self, data: bytes, key: str, recursion_depth: int = 1) -> bytes:
        self._validates_inputs(key, recursion_depth)
        return data

    def decrypt(self, data: bytes, key: str, recursion_depth: int = 1) -> bytes:
        self._validates_inputs(key, recursion_depth)
        return data


def test_cannot_instantiate_abstract_protocol() -> None:
    with pytest.raises(TypeError):
        EncryptionProtocol()  # type: ignore[abstract]


def test_input_validation_rejects_bad_keys_and_depths() -> None:
    cipher = DummyCipher()
    assert cipher.encrypt(b"hello", "valid-key", recursion_depth=1) == b"hello"
    assert cipher.encrypt(b"hello", "valid-key", recursion_depth=5) == b"hello"

    with pytest.raises(InvalidKeyError):
        cipher.encrypt(b"hello", "")

    with pytest.raises(InvalidKeyError):
        cipher.encrypt(b"hello", "   ")

    with pytest.raises(InvalidKeyError):
        cipher.encrypt(b"hello", "valid-key", recursion_depth=0)

    with pytest.raises(InvalidKeyError):
        cipher.encrypt(b"hello", "valid-key", recursion_depth=6)


def test_registry_register_lookup_and_normalization() -> None:
    registry = ProtocolRegistry()
    cipher = DummyCipher("  TiEr1 ")
    registry.register(cipher)

    assert "tier1" in registry
    assert "  TIER1  " in registry
    assert "unknown" not in registry
    assert 123 not in registry
    assert registry.get("TIER1") is cipher
    assert registry.list_protocols() == ["tier1"]


def test_registry_rejects_invalid_and_duplicate_protocols() -> None:
    registry = ProtocolRegistry()

    with pytest.raises(TypeError):
        registry.register("not-a-protocol")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        registry.register(DummyCipher)  # type: ignore[arg-type]

    registry.register(DummyCipher("tier1"))
    with pytest.raises(ValueError):
        registry.register(DummyCipher("TIER1"))

    with pytest.raises(UnknownProtocolError):
        registry.get("missing")
