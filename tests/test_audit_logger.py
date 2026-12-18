"""Unit tests for the append-only JSONL AuditLogger service."""

from pathlib import Path
import pytest

from apsogos.core.exceptions import FileOperationError
from apsogos.services.audit_logger import AuditLogger


@pytest.fixture(name="logger")
def logger_fixture(tmp_path: Path) -> AuditLogger:
    """Provide an AuditLogger isolated inside pytest's temporary directory."""
    return AuditLogger(log_path=tmp_path / "audit.log")


def test_first_run_returns_empty_without_creating_file(logger: AuditLogger) -> None:
    """Reading before any event is logged returns [] and does not touch disk."""
    assert logger.read_logs() == []
    assert not logger.log_path.exists()


def test_log_event_appends_jsonl_and_respects_limit(logger: AuditLogger) -> None:
    """Multiple calls append separate JSON lines and read_logs returns the newest N."""
    logger.log_event(action=" ENCRYPT ", protocol=" Tier1 ", byte_length=0, status="success", recursion_depth=1)
    logger.log_event(action="decrypt", protocol="tier2", byte_length=42, status="SUCCESS", recursion_depth=3)
    logger.log_event(action="encrypt", protocol="tier3", byte_length=128, status="FAILURE", recursion_depth=5)

    # Confirm all 3 lines exist on disk
    raw_lines = logger.log_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == 3

    # Confirm limit=2 returns only the 2 most recent entries in order
    recent = logger.read_logs(limit=2)
    assert len(recent) == 2
    assert recent[0]["protocol"] == "tier2"
    assert recent[1]["protocol"] == "tier3"
    assert recent[1]["status"] == "FAILURE"

    # Confirm exact 6-key schema and normalization on the first entry
    first = logger.read_logs(limit=5)[0]
    assert set(first.keys()) == {
        "timestamp",
        "action",
        "protocol",
        "recursion_depth",
        "byte_length",
        "status",
    }
    assert first["action"] == "encrypt"
    assert first["protocol"] == "tier1"
    assert first["byte_length"] == 0


def test_read_logs_skips_corrupted_and_non_dict_lines(logger: AuditLogger) -> None:
    """Malformed JSON lines, blank lines, and non-dict JSON are safely ignored."""
    logger.log_event(action="encrypt", protocol="tier1", byte_length=10)
    with open(logger.log_path, "a", encoding="utf-8") as handle:
        handle.write("\n")
        handle.write("{corrupted json line\n")
        handle.write("[1, 2, 3]\n")
    logger.log_event(action="decrypt", protocol="tier1", byte_length=10)

    logs = logger.read_logs()
    assert len(logs) == 2
    assert [entry["action"] for entry in logs] == ["encrypt", "decrypt"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"action": "delete", "protocol": "tier1", "byte_length": 10},
        {"action": 123, "protocol": "tier1", "byte_length": 10},
        {"action": "encrypt", "protocol": "   ", "byte_length": 10},
        {"action": "encrypt", "protocol": "tier1", "byte_length": -1},
        {"action": "encrypt", "protocol": "tier1", "byte_length": True},
        {"action": "encrypt", "protocol": "tier1", "byte_length": 10, "recursion_depth": 0},
        {"action": "encrypt", "protocol": "tier1", "byte_length": 10, "recursion_depth": 6},
        {"action": "encrypt", "protocol": "tier1", "byte_length": 10, "recursion_depth": True},
        {"action": "encrypt", "protocol": "tier1", "byte_length": 10, "status": "PENDING"},
    ],
)
def test_log_event_rejects_invalid_inputs(logger: AuditLogger, kwargs: dict) -> None:
    """Bad types, empty protocols, bools, and out-of-range values raise ValueError."""
    with pytest.raises(ValueError):
        logger.log_event(**kwargs)


def test_clear_logs_removes_file_and_handles_missing_file(logger: AuditLogger) -> None:
    """Clearing works silently on a missing file and wipes existing logs."""
    logger.clear_logs()  # Should not raise when file does not exist

    logger.log_event(action="encrypt", protocol="tier1", byte_length=5)
    assert logger.log_path.exists()

    logger.clear_logs()
    assert not logger.log_path.exists()
    assert logger.read_logs() == []


def test_directory_path_raises_file_operation_error(tmp_path: Path) -> None:
    """Passing a directory instead of a file raises FileOperationError."""
    bad_logger = AuditLogger(log_path=tmp_path)

    with pytest.raises(FileOperationError):
        bad_logger.log_event(action="encrypt", protocol="tier1", byte_length=5)
    with pytest.raises(FileOperationError):
        bad_logger.read_logs()
    with pytest.raises(FileOperationError):
        bad_logger.clear_logs()
