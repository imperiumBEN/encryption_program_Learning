"""Persistent JSON state and sanitized operation history for Apsogos."""
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, TypeGuard

from apsogos.core.exceptions import InvalidKeyError, UnknownProtocolError
from apsogos.core.protocol import ProtocolRegistry


class StateManager:
    """Manage active session preferences and cleaned up audits trail to memory"""
    DEFAULT_PROTOCOL = "tier1"
    DEFAULT_DEPTH = 1
    MAX_HISTORY_ENTRIES = 100
    SCHEMA_VERSION = 1
    VALID_ACTIONS = frozenset({"encrypt", "decrypt"})

    def __init__(self,state_path:Path | None = None) -> None:
        self._path: Path = state_path or (Path.home() / ".apsogos" / "state.json")
        self._active_protocol: str = self.DEFAULT_PROTOCOL
        self._recursive_depth: int = self.DEFAULT_DEPTH
        self._history: list[dict[str,Any]] = []
        self.load()

    @property
    def active_protocol(self)->  str:
        """Return the currently selected cipher slug."""
        return self._active_protocol
    @property
    def recursion_depth(self)-> int:
        """Return the active recursion depth (1..5)."""
        return self._recursive_depth
    @property
    def history(self)-> list[dict[str,Any]]:
        """Return a shallow copy of sanitized operation history."""
        return [dict(entry) for entry in self._history]

    @staticmethod
    def is_valid_depth(recurse_depth: object) -> TypeGuard[int]:
        """Return whether a value is an integer depth within the supported range."""
        return (
            isinstance(recurse_depth, int)
            and not isinstance(recurse_depth, bool)
            and 1 <= recurse_depth <= 5
        )

    def _is_valid_history_entry(self, entry: object) -> TypeGuard[dict[str, Any]]:
        """Return whether a stored history entry has all expected field values."""
        if not isinstance(entry, dict):
            return False

        timestamp = entry.get("timestamp")
        action = entry.get("action")
        protocol = entry.get("protocol")
        recursion_depth = entry.get("recursion_depth")
        byte_length = entry.get("byte_length")
        if (
            not isinstance(timestamp, str)
            or not isinstance(action, str)
            or action not in self.VALID_ACTIONS
            or not isinstance(protocol, str)
            or not protocol.strip()
            or not self.is_valid_depth(recursion_depth)
            or not isinstance(byte_length, int)
            or isinstance(byte_length, bool)
            or byte_length < 0
        ):
            return False

        try:
            datetime.fromisoformat(timestamp)
        except ValueError:
            return False
        return True

    def _reset_defaults(self)-> None:
        """Restore in-memory fields to clean defaults."""
        self._active_protocol = self.DEFAULT_PROTOCOL
        self._recursive_depth = self.DEFAULT_DEPTH
        self._history = []
    def set_protocol(self, name:str, registry: ProtocolRegistry)-> None:
        """Validates first from the protocol registry and update active protocol and save"""
        if not isinstance(name, str) or not name.strip():
            raise UnknownProtocolError(str(name), registry.list_protocols())
        cleaned = name.strip().lower()
        if cleaned not in registry:
            raise UnknownProtocolError(str(name), registry.list_protocols())
        self._active_protocol = cleaned
        self.save()

    def set_recursion_depth(self,depth: int)-> None:
        """Validates depth bounds, update and persist"""
        if not self.is_valid_depth(depth):
            raise InvalidKeyError("Recursion depth must be an integer within range of 1 & 5")
        self._recursive_depth = depth
        self.save()

    def save(self)->None:
        """Save current state to json file"""
        self._path.parent.mkdir(parents=True,exist_ok=True)
        template = {
            "schema_version": self.SCHEMA_VERSION,
            "active_protocol":self._active_protocol,
            "recursion_depth":self._recursive_depth,
            "history":self._history
        }
        tmp_path = self._path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(template, indent=4), encoding="utf-8")
        tmp_path.replace(self._path)
        try:
            self._path.chmod(0o600)
        except OSError:
            pass


    def load(self)-> None:
        """Load state from disk, falling back to an empty list if file not found or currupted"""
        if not self._path.exists():
            self._reset_defaults()
            return
        try:
            data = self._path.read_text(encoding="utf-8")
            extract = json.loads(data)
        except(OSError,json.JSONDecodeError, ValueError):
            self._reset_defaults()
            return

        if not isinstance(extract,dict):
            self._reset_defaults()
            return

        schema_version = extract.get("schema_version", self.SCHEMA_VERSION)
        if type(schema_version) is not int or schema_version != self.SCHEMA_VERSION:
            self._reset_defaults()
            return

        protocol = extract.get("active_protocol",self.DEFAULT_PROTOCOL)
        if isinstance(protocol,str) and protocol.strip():
            self._active_protocol = protocol.strip().lower()
        else:
            self._active_protocol = self.DEFAULT_PROTOCOL
        depth = extract.get("recursion_depth", self.DEFAULT_DEPTH)
        if  self.is_valid_depth(depth):
            self._recursive_depth = depth
        else:
            self._recursive_depth = self.DEFAULT_DEPTH
        history = extract.get("history",[])
        if isinstance (history,list):
            valid_history = [
                {
                    "timestamp": entry["timestamp"],
                    "action": entry["action"],
                    "protocol": entry["protocol"].strip().lower(),
                    "recursion_depth": entry["recursion_depth"],
                    "byte_length": entry["byte_length"],
                }
                for entry in history
                if self._is_valid_history_entry(entry)
            ]
            self._history = valid_history[-self.MAX_HISTORY_ENTRIES:]
        else:
            self._history = []

    def clear_history(self)-> None:
        """WIpe all the recorded history entries and persist"""
        self._history = []
        self.save()
    def record_operation(
            self,
            action: str,
            protocol: str,
            recursion_depth: int,
            byte_length: int
    )-> None:
        """Save a cleaned and detailed log of the last operation"""
        if not isinstance(action, str) or action not in self.VALID_ACTIONS:
            raise ValueError("Unsupported action; expected 'encrypt' or 'decrypt'.")
        if not isinstance(protocol, str) or not protocol.strip():
            raise ValueError("Protocol cannnot be an empty string.")
        if not self.is_valid_depth(recursion_depth):
            raise InvalidKeyError("Recursion depth must be an int withing the range of 1 to 5")
        if (
            not isinstance(byte_length, int)
            or isinstance(byte_length, bool)
            or byte_length < 0
        ):
            raise ValueError("Byte length must be a non-negative integer.")
        data_log: dict[str,Any] = {
            "timestamp":datetime.now(timezone.utc).isoformat(),
            "action":action,
            "protocol": protocol.strip().lower(),
            "recursion_depth": recursion_depth,
            "byte_length":byte_length
        }
        self._history.append(data_log)
        if len(self._history) > self.MAX_HISTORY_ENTRIES:
            self._history = self._history[-self.MAX_HISTORY_ENTRIES:]
        self.save()
