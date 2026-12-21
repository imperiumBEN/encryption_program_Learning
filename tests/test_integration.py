"""End-to-end integration tests for EncryptionProgram."""

from pathlib import Path

import pytest

from apsogos.core.exceptions import (
    CorruptedCiphertextError,
    FileOperationError,
    InvalidKeyError,
    UnknownProtocolError,
)
from apsogos.core.protocol import EncryptionProtocol, ProtocolRegistry
from apsogos.program import EncryptionProgram
from apsogos.services.audit_logger import AuditLogger
from apsogos.services.file_handler import FileHandler
from apsogos.state import StateManager


class DummyXorCipher(EncryptionProtocol):
    """Minimal reversible cipher for testing EncryptionProgram without Gate 4 ciphers."""

    @property
    def name(self) -> str:
        """Return the dummy cipher slug."""
        return "dummy"

    def encrypt(self, data: bytes, key: str, recursion_depth: int = 1) -> bytes:
        self._validates_inputs(key, recursion_depth)
        key_bytes = key.encode("utf-8")
        return bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data))

    def decrypt(self, data: bytes, key: str, recursion_depth: int = 1) -> bytes:
        return self.encrypt(data, key, recursion_depth)


class SecondDummyCipher(DummyXorCipher):
    """Second registered cipher for testing protocol switching and recovery."""

    @property
    def name(self) -> str:
        """Return the backup dummy cipher slug."""
        return "backup"


@pytest.fixture(name="program")
def program_fixture(tmp_path: Path) -> EncryptionProgram:
    """Build an EncryptionProgram backed entirely by temporary files."""
    registry = ProtocolRegistry()
    registry.register(DummyXorCipher())
    registry.register(SecondDummyCipher())

    state = StateManager(state_path=tmp_path / "state.json")
    files = FileHandler(output_dir=tmp_path / "output")
    logger = AuditLogger(log_path=tmp_path / "audit.log")
    return EncryptionProgram(
        registry=registry,
        state=state,
        files=files,
        logger=logger,
    )


def test_startup_recovery_falls_back_to_first_registered_protocol(tmp_path: Path) -> None:
    """Unregistered active_protocol in state.json falls back to the first available slug."""
    state_path = tmp_path / "state.json"
    state_path.write_text(
        '{"active_protocol": "removed_cipher", "recursion_depth": 2, "history": []}',
        encoding="utf-8",
    )

    registry = ProtocolRegistry()
    registry.register(DummyXorCipher())
    registry.register(SecondDummyCipher())

    program = EncryptionProgram(
        registry=registry,
        state=StateManager(state_path=state_path),
        files=FileHandler(output_dir=tmp_path / "output"),
        logger=AuditLogger(log_path=tmp_path / "audit.log"),
    )

    # Sorted registered list is ["backup", "dummy"]
    assert program.active_protocol == program.available_protocols[0]
    assert program.recursion_depth == 2


def test_text_roundtrip_records_metadata_without_secrets(program: EncryptionProgram) -> None:
    """Encrypting and decrypting text succeeds, logs metadata, and leaks zero secrets."""
    secret_key = "super-secret-passphrase"
    plaintext = "Hello, Apsogos v1.0.0!"

    armored = program.encrypt_text(plaintext, secret_key)
    assert armored != plaintext

    restored = program.decrypt_text(armored, secret_key)
    assert restored == plaintext

    logs = program.get_recent_logs(limit=10)
    assert len(logs) == 2
    assert [entry["action"] for entry in logs] == ["encrypt", "decrypt"]
    assert all(entry["status"] == "SUCCESS" for entry in logs)

    # Verify zero secrets persisted in audit.log or state.json
    raw_audit = program.logger.log_path.read_text(encoding="utf-8")
    raw_state = program.state._path.read_text(encoding="utf-8")  # pylint: disable=protected-access
    for sensitive in (secret_key, plaintext, armored):
        assert sensitive not in raw_audit
        assert sensitive not in raw_state


def test_file_roundtrip_and_overwrite_guard(program: EncryptionProgram, tmp_path: Path) -> None:
    """File pipelines round-trip UTF-8 text and enforce overwrite protection."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "secret.enc"
    out = tmp_path / "restored.txt"
    src.write_text("Top secret file contents.", encoding="utf-8")

    result_enc = program.encrypt_file(src, enc, key="file-key")
    assert result_enc == enc
    assert enc.exists()

    with pytest.raises(FileOperationError):
        program.encrypt_file(src, enc, key="file-key", overwrite=False)

    program.encrypt_file(src, enc, key="file-key", overwrite=True)

    result_out = program.decrypt_file(enc, out, key="file-key")
    assert result_out == out
    assert out.read_text(encoding="utf-8") == "Top secret file contents."


def test_failure_paths_log_failure_and_reraise(program: EncryptionProgram) -> None:
    """Domain errors log FAILURE in audit.log and propagate untouched."""
    with pytest.raises(InvalidKeyError):
        program.encrypt_text("hello", key="")

    with pytest.raises(CorruptedCiphertextError):
        program.decrypt_text("!!!not-valid-base64!!!", key="valid-key")

    logs = program.get_recent_logs(limit=10)
    assert len(logs) == 2
    assert [entry["status"] for entry in logs] == ["FAILURE", "FAILURE"]


def test_settings_persist_across_restart(tmp_path: Path) -> None:
    """Switching protocol and recursion depth survives creating a fresh EncryptionProgram."""
    state_path = tmp_path / "state.json"
    log_path = tmp_path / "audit.log"

    def make_app() -> EncryptionProgram:
        registry = ProtocolRegistry()
        registry.register(DummyXorCipher())
        registry.register(SecondDummyCipher())
        return EncryptionProgram(
            registry=registry,
            state=StateManager(state_path=state_path),
            files=FileHandler(output_dir=tmp_path / "output"),
            logger=AuditLogger(log_path=log_path),
        )

    first = make_app()
    assert first.switch_protocol(" DUMMY ") == "dummy"
    assert first.set_recursion_depth(4) == 4

    with pytest.raises(UnknownProtocolError):
        first.switch_protocol("nonexistent")

    second = make_app()
    assert second.active_protocol == "dummy"
    assert second.recursion_depth == 4
