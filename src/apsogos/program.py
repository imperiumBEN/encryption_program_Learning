"""Application facade coordinating core encryption, state, file I/O, and audit logging."""

from pathlib import Path
from typing import Any
from apsogos.core.exceptions import ApsogosError
from apsogos.core.protocol import ProtocolRegistry
from apsogos.core.armour import armor_bytes, text_to_bytes, bytes_to_text, unarmor_bytes
from apsogos.state import StateManager
from apsogos.services.file_handler import FileHandler
from apsogos.services.audit_logger import AuditLogger


class EncryptionProgram:
    """Facade coordinating the protocol registry, state manager, file handler, and audit logger."""

    def __init__(
        self,
        registry: ProtocolRegistry | None = None,
        state: StateManager | None = None,
        files: FileHandler | None = None,
        logger: AuditLogger | None = None,
    ) -> None:
        """Compose core and service collaborators and recover from an unregistered active protocol."""
        self.registry = registry if registry is not None else ProtocolRegistry()
        self.state = state if state is not None else StateManager()
        self.files = files if files is not None else FileHandler()
        self.logger = logger if logger is not None else AuditLogger()
        if self.state.active_protocol not in self.registry:
            available_ = self.registry.list_protocols()
            if available_:
                self.state.set_protocol(available_[0], self.registry)

    @property
    def active_protocol(self) -> str:
        """Return the normalized slug of the currently active protocol."""
        return self.state.active_protocol

    @property
    def recursion_depth(self) -> int:
        """Return the active recursion depth (1..5)."""
        return self.state.recursion_depth

    @property
    def available_protocols(self) -> list[str]:
        """Return a sorted list of registered protocol slugs."""
        return self.registry.list_protocols()

    def switch_protocol(self, name: str) -> str:
        """Validate, persist, and return the newly selected protocol slug."""
        self.state.set_protocol(name, self.registry)
        return self.state.active_protocol

    def set_recursion_depth(self, depth: int) -> int:
        """Validate, persist, and return the updated recursion depth (1..5)."""
        self.state.set_recursion_depth(depth)
        return self.state.recursion_depth

    def get_recent_logs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return up to the most recent `limit` audit log entries."""
        return self.logger.read_logs(limit=limit)

    def encrypt_text(self, plaintext: str, key: str) -> str:
        """Encrypt UTF-8 plaintext into a Base64-armored string and record operational metadata."""
        protocol_used = self.active_protocol
        depth = self.recursion_depth
        byte_length = 0
        try:
            raw_bytes = text_to_bytes(plaintext)
            byte_length = len(raw_bytes)

            cipher = self.registry.get(protocol_used)
            cipher_bytes = cipher.encrypt(raw_bytes, key, depth)
            armoured_data = armor_bytes(cipher_bytes)
            self.state.record_operation(
                action="encrypt",
                protocol=protocol_used,
                recursion_depth=depth,
                byte_length=byte_length,
            )
            self.logger.log_event(
                action="encrypt",
                protocol=protocol_used,
                byte_length=byte_length,
                status="SUCCESS",
                recursion_depth=depth,
            )
            return armoured_data
        except ApsogosError:
            self.logger.log_event(
                action="encrypt",
                protocol=protocol_used,
                byte_length=byte_length,
                status="FAILURE",
                recursion_depth=depth,
            )
            raise

    def decrypt_text(self, armoured_text: str, key: str) -> str:
        """Decrypt a Base64-armored string back to UTF-8 plaintext and record operational metadata."""
        protocol_used = self.active_protocol
        depth = self.recursion_depth
        byte_length = 0
        try:
            cipher = self.registry.get(protocol_used)
            cipher_bytes = unarmor_bytes(armoured_text)
            byte_length = len(cipher_bytes)
            raw_bytes = cipher.decrypt(cipher_bytes, key, depth)
            byte_length = len(raw_bytes)
            plaintext = bytes_to_text(raw_bytes)
            self.state.record_operation(
                action="decrypt",
                protocol=protocol_used,
                recursion_depth=depth,
                byte_length=byte_length,
            )
            self.logger.log_event(
                action="decrypt",
                protocol=protocol_used,
                byte_length=byte_length,
                status="SUCCESS",
                recursion_depth=depth,
            )
            return plaintext
        except ApsogosError:
            self.logger.log_event(
                action="decrypt",
                protocol=protocol_used,
                byte_length=byte_length,
                status="FAILURE",
                recursion_depth=depth,
            )
            raise

    def encrypt_file(
        self,
        src_path: Path | str,
        dst_path: Path | str,
        key: str,
        overwrite: bool = False,
    ) -> Path:
        """Read plaintext from `src_path`, encrypt it, and write the armored output to `dst_path`."""
        plaintext = self.files.read_text(src_path)
        cipher = self.encrypt_text(plaintext, key)
        return self.files.write_text(file_path=dst_path, content=cipher, overwrite=overwrite)

    def decrypt_file(
        self,
        src_path: Path | str,
        dst_path: Path | str,
        key: str,
        overwrite: bool = False,
    ) -> Path:
        """Read armored text from `src_path`, decrypt it, and write the plaintext output to `dst_path`."""
        ciphertext = self.files.read_text(src_path)
        plaintext = self.decrypt_text(ciphertext, key)
        return self.files.write_text(file_path=dst_path, content=plaintext, overwrite=overwrite)
