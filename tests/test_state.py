"""Tests for the JSON-backed StateManager."""

import json
from pathlib import Path

import pytest

from apsogos.core.exceptions import InvalidKeyError, UnknownProtocolError
from apsogos.core.protocol import ProtocolRegistry
from apsogos.state import StateManager


class DummyRegistry(ProtocolRegistry):
    """Small registry stand-in for protocol selection tests."""

    def __init__(self, protocols: set[str]) -> None:
        """Store the protocol names accepted by this test registry."""
        super().__init__()
        self.protocols = {proto.strip().lower() for proto in protocols}

    def __contains__(self, item: object) -> bool:
        """Return whether a normalized protocol name is available."""
        if not isinstance(item, str):
            return False
        return item.strip().lower() in self.protocols

    def list_protocols(self) -> list[str]:
        """Return the available protocol names in sorted order."""
        return sorted(self.protocols)


@pytest.fixture(name="temp_state_path")
def _temp_state_path_fixture(tmp_path: Path) -> Path:
    """Provide an isolated temporary path for state.json."""
    return tmp_path / "state.json"


@pytest.fixture(name="dummy_registry")
def _dummy_registry_fixture() -> DummyRegistry:
    """Provide a dummy protocol registry with tier1 and tier2."""
    return DummyRegistry({"tier1", "tier2"})


def test_new_state_uses_defaults_without_creating_file(
    temp_state_path: Path,
) -> None:
    """A missing state file leaves defaults in memory and on disk."""
    manager = StateManager(state_path=temp_state_path)

    assert manager.active_protocol == StateManager.DEFAULT_PROTOCOL
    assert manager.recursion_depth == StateManager.DEFAULT_DEPTH
    assert manager.history == []
    assert not temp_state_path.exists()


def test_settings_are_saved_as_json_and_reloaded(
    temp_state_path: Path, dummy_registry: DummyRegistry
) -> None:
    """Protocol and recursion settings persist through the JSON file."""
    manager = StateManager(state_path=temp_state_path)

    manager.set_protocol(" TIER2 ", dummy_registry)
    manager.set_recursion_depth(3)

    saved_data = json.loads(temp_state_path.read_text(encoding="utf-8"))
    assert saved_data["active_protocol"] == "tier2"
    assert saved_data["recursion_depth"] == 3

    reloaded_manager = StateManager(state_path=temp_state_path)
    assert reloaded_manager.active_protocol == "tier2"
    assert reloaded_manager.recursion_depth == 3


def test_operation_history_is_saved_and_reloaded(temp_state_path: Path) -> None:
    """Recorded operation details are available after reloading state."""
    manager = StateManager(state_path=temp_state_path)

    manager.record_operation("encrypt", "tier1", 2, 256)

    reloaded_manager = StateManager(state_path=temp_state_path)
    assert len(reloaded_manager.history) == 1
    entry = reloaded_manager.history[0]
    assert entry["action"] == "encrypt"
    assert entry["protocol"] == "tier1"
    assert entry["recursion_depth"] == 2
    assert entry["byte_length"] == 256
    assert "timestamp" in entry


def test_clear_history_wipes_entries_and_persists(temp_state_path: Path) -> None:
    """Clearing history empties both in-memory state and persisted JSON."""
    manager = StateManager(state_path=temp_state_path)
    manager.record_operation("encrypt", "tier1", 1, 64)
    manager.record_operation("decrypt", "tier1", 1, 64)
    assert len(manager.history) == 2

    manager.clear_history()
    assert manager.history == []

    reloaded_manager = StateManager(state_path=temp_state_path)
    assert reloaded_manager.history == []


def test_history_caps_at_max_entries_keeping_newest(temp_state_path: Path) -> None:
    """Recording beyond MAX_HISTORY_ENTRIES trims the oldest entries."""
    manager = StateManager(state_path=temp_state_path)
    total_records = StateManager.MAX_HISTORY_ENTRIES + 5

    for byte_len in range(total_records):
        manager.record_operation("encrypt", "tier1", 1, byte_len)

    assert len(manager.history) == StateManager.MAX_HISTORY_ENTRIES
    assert manager.history[0]["byte_length"] == 5
    assert manager.history[-1]["byte_length"] == total_records - 1


def test_invalid_history_entries_are_discarded(temp_state_path: Path) -> None:
    """Malformed persisted entries are ignored while valid entries survive."""
    manager = StateManager(state_path=temp_state_path)
    manager.record_operation("encrypt", "tier1", 1, 64)
    saved_data = json.loads(temp_state_path.read_text(encoding="utf-8"))
    saved_data["history"] = [None, "invalid", {"action": "encrypt"}, *saved_data["history"]]
    temp_state_path.write_text(json.dumps(saved_data), encoding="utf-8")

    reloaded_manager = StateManager(state_path=temp_state_path)

    assert len(reloaded_manager.history) == 1
    assert reloaded_manager.history[0]["byte_length"] == 64


def test_invalid_protocol_raises_unknown_protocol_error(
    temp_state_path: Path, dummy_registry: DummyRegistry
) -> None:
    """Unregistered or blank protocol names are rejected."""
    manager = StateManager(state_path=temp_state_path)

    with pytest.raises(UnknownProtocolError):
        manager.set_protocol("unknown_cipher", dummy_registry)

    with pytest.raises(UnknownProtocolError):
        manager.set_protocol("   ", dummy_registry)


@pytest.mark.parametrize("bad_depth", [0, -2, 6, True, False, "2"])
def test_invalid_recursion_depth_raises_invalid_key_error(
    temp_state_path: Path, bad_depth: object
) -> None:
    """Out-of-bounds depths, booleans, and non-integers are rejected."""
    manager = StateManager(state_path=temp_state_path)

    with pytest.raises(InvalidKeyError):
        manager.set_recursion_depth(bad_depth)  # type: ignore[arg-type]


def test_invalid_record_operation_inputs_raise_errors(
    temp_state_path: Path,
) -> None:
    """Unsupported actions, blank protocols, and invalid depths are rejected."""
    manager = StateManager(state_path=temp_state_path)

    with pytest.raises(ValueError):
        manager.record_operation("compress", "tier1", 1, 128)

    with pytest.raises(ValueError):
        manager.record_operation("encrypt", "   ", 1, 128)

    with pytest.raises(InvalidKeyError):
        manager.record_operation("encrypt", "tier1", 0, 128)


@pytest.mark.parametrize("bad_action", [None, [], "compress"])
def test_invalid_action_types_raise_value_error(
    temp_state_path: Path, bad_action: object
) -> None:
    """Actions must be strings naming a supported operation."""
    manager = StateManager(state_path=temp_state_path)

    with pytest.raises(ValueError):
        manager.record_operation(  # type: ignore[arg-type]
            bad_action, "tier1", 1, 128
        )


@pytest.mark.parametrize("bad_length", [-1, True, 1.5, "128", None])
def test_invalid_byte_lengths_raise_value_error(
    temp_state_path: Path, bad_length: object
) -> None:
    """Byte lengths must be non-negative integers, excluding booleans."""
    manager = StateManager(state_path=temp_state_path)

    with pytest.raises(ValueError):
        manager.record_operation(  # type: ignore[arg-type]
            "encrypt", "tier1", 1, bad_length
        )


def test_invalid_json_resets_state_to_defaults(temp_state_path: Path) -> None:
    """Malformed JSON causes the manager to restore its default state."""
    temp_state_path.write_text("{invalid json", encoding="utf-8")

    manager = StateManager(state_path=temp_state_path)

    assert manager.active_protocol == StateManager.DEFAULT_PROTOCOL
    assert manager.recursion_depth == StateManager.DEFAULT_DEPTH
    assert manager.history == []


def test_unsupported_schema_version_resets_state(temp_state_path: Path) -> None:
    """Unknown state formats are not interpreted as the current schema."""
    temp_state_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "active_protocol": "tier2",
                "recursion_depth": 4,
                "history": [],
            }
        ),
        encoding="utf-8",
    )

    manager = StateManager(state_path=temp_state_path)

    assert manager.active_protocol == StateManager.DEFAULT_PROTOCOL
    assert manager.recursion_depth == StateManager.DEFAULT_DEPTH
    assert manager.history == []


def test_non_dict_json_and_out_of_range_values_fall_back_safely(
    temp_state_path: Path,
) -> None:
    """Non-object JSON payloads or tampered values fall back cleanly."""
    temp_state_path.write_text("[1, 2, 3]", encoding="utf-8")
    list_manager = StateManager(state_path=temp_state_path)
    assert list_manager.active_protocol == StateManager.DEFAULT_PROTOCOL
    assert list_manager.recursion_depth == StateManager.DEFAULT_DEPTH

    tampered = {
        "active_protocol": "tier2",
        "recursion_depth": 99,
        "history": "not-a-list",
    }
    temp_state_path.write_text(json.dumps(tampered), encoding="utf-8")
    tampered_manager = StateManager(state_path=temp_state_path)
    assert tampered_manager.active_protocol == "tier2"
    assert tampered_manager.recursion_depth == StateManager.DEFAULT_DEPTH
    assert tampered_manager.history == []
