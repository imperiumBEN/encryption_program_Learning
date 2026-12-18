
"""UTF-8 and Base64 serialization helpers for the Apsogos cryptographic engine."""

from base64 import b64decode, b64encode
import binascii

from apsogos.core.exceptions import CorruptedCiphertextError


def text_to_bytes(plain_text: str) -> bytes:
    """Encode a UTF-8 string into raw bytes."""
    if not isinstance(plain_text, str):
        raise TypeError(f"Expected str, got {type(plain_text).__name__}.")
    return plain_text.encode(encoding="utf-8")


def bytes_to_text(raw_bytes: bytes) -> str:
    """Decode raw UTF-8 bytes back into a Python string."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError(f"Expected bytes, got {type(raw_bytes).__name__}.")
    try:
        return raw_bytes.decode(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise CorruptedCiphertextError(
            "Decrypted payload is not valid UTF-8 (wrong key or corrupted data)."
        ) from exc


def armor_bytes(cipher_bytes: bytes) -> str:
    """Encode raw ciphertext bytes into a printable ASCII Base64 string."""
    if not isinstance(cipher_bytes, bytes):
        raise TypeError(f"Expected bytes, got {type(cipher_bytes).__name__}.")
    return b64encode(cipher_bytes).decode(encoding="ascii")


def unarmor_bytes(armored_text: str) -> bytes:
    """Decode an armored Base64 string back into raw ciphertext bytes."""
    if not isinstance(armored_text, str):
        raise TypeError(f"Expected str, got {type(armored_text).__name__}.")
    stripped = armored_text.strip()
    try:
        return b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CorruptedCiphertextError(
            "Ciphertext is not valid Base64 armor."
        ) from exc
