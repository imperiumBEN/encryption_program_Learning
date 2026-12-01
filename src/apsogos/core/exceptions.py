"""Domain-specific exception hierarchy for the Apsogos encryption system."""

from __future__ import annotations

from pathlib import Path


class ApsogosError(Exception):
    """Base exception for all Apsogos domain, cryptographic, and service errors."""


class UnknownProtocolError(ApsogosError):
    """Raised when a requested encryption protocol slug is not registered."""

    def __init__(self, protocol_name: str, available: list[str] | None = None) -> None:
        self.protocol_name = protocol_name
        self.available = available or []

        if self.available:
            supported = ", ".join(self.available)
            message = f"Unknown protocol {protocol_name!r}. Available protocols: {supported}."
        else:
            message = f"Unknown protocol {protocol_name!r}. No protocols are currently registered."

        super().__init__(message)


class InvalidKeyError(ApsogosError):
    """Raised when an encryption key or round configuration is empty, missing, or invalid."""


class CorruptedCiphertextError(ApsogosError):
    """Raised when ciphertext armoring, block padding, or UTF-8 decoding fails."""


class FileOperationError(ApsogosError):
    """Raised when reading or writing a user plaintext/ciphertext file fails."""

    def __init__(self, path: str | Path, reason: str) -> None:
        self.path = Path(path)
        self.reason = reason
        super().__init__(f"File operation failed for {str(self.path)!r}: {reason}")


class ProtocolLoadError(ApsogosError):
    """Raised when an optional cipher backend or plugin dependency fails to import."""

    def __init__(self, protocol_name: str, dependency: str, reason: str = "") -> None:
        self.protocol_name = protocol_name
        self.dependency = dependency
        detail = f" ({reason})" if reason else ""
        message = (
            f"Cannot load protocol {protocol_name!r}: missing or broken dependency "
            f"{dependency!r}{detail}."
        )
        super().__init__(message)
