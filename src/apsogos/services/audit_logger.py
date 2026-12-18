
"""Append-only JSONL audit logger for Apsogos."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from apsogos.core.exceptions import FileOperationError


class AuditLogger:
    """Record and retrieve operational audit events as JSON Lines."""

    DEFAULT_LOG_PATH: Path = Path.home() / ".apsogos" / "audit.log"
    VALID_ACTIONS: frozenset[str] = frozenset({"encrypt", "decrypt"})
    VALID_STATUS: frozenset[str] = frozenset({"SUCCESS", "FAILURE"})

    def __init__(self, log_path: Path | str | None = None) -> None:
        """Initialize the logger with an optional custom log file path."""
        self._log_path: Path = (
            Path(log_path).expanduser()
            if log_path is not None
            else self.DEFAULT_LOG_PATH
        )

    @property
    def log_path(self) -> Path:
        """Return the configured path to the audit log file."""
        return self._log_path

    def log_event(
        self,
        action: str,
        protocol: str,
        byte_length: int,
        status: str = "SUCCESS",
        recursion_depth: int = 1,
    ) -> None:
        """Validate metadata and append a single JSONL event record."""
        if not isinstance(action, str):
            raise ValueError(f"Invalid input: {action!r} must be a string.")
        if not isinstance(status, str):
            raise ValueError(f"Invalid input: {status!r} must be a string.")
        if not isinstance(protocol, str) or not protocol.strip():
            raise ValueError("Protocol must be a non-empty string.")
        if (
            isinstance(recursion_depth, bool)
            or not isinstance(recursion_depth, int)
            or not (1 <= recursion_depth <= 5)
        ):
            raise ValueError("Recursion depth must be an integer between 1 and 5.")
        if (
            isinstance(byte_length, bool)
            or not isinstance(byte_length, int)
            or byte_length < 0
        ):
            raise ValueError("Byte length must be a non-negative integer.")

        slug_action = action.strip().lower()
        slug_protocol = protocol.strip().lower()
        slug_status = status.strip().upper()
        if slug_action not in self.VALID_ACTIONS:
            raise ValueError(f"Action {action!r} is not supported.")
        if slug_status not in self.VALID_STATUS:
            raise ValueError(f"Status {status!r} is not supported.")

        template: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": slug_action,
            "protocol": slug_protocol,
            "recursion_depth": recursion_depth,
            "byte_length": byte_length,
            "status": slug_status,
        }

        if self._log_path.is_dir():
            raise FileOperationError(self._log_path, "Path is a directory.")

        try:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._log_path, "a", encoding="utf-8") as audit:
                entry_line = json.dumps(template) + "\n"
                audit.write(entry_line)
        except (OSError, UnicodeEncodeError) as exc:
            raise FileOperationError(self._log_path, str(exc)) from exc

    def read_logs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return up to the most recent valid event records."""
        parsed_log: list[dict[str, Any]] = []
        if not self._log_path.exists():
            return parsed_log
        if self._log_path.is_dir():
            raise FileOperationError(self._log_path, "Path is not a regular file.")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            return parsed_log

        try:
            with open(self._log_path, "r", encoding="utf-8") as audit:
                for line in audit:
                    start = line.find("{")
                    if start == -1:
                        continue
                    try:
                        parsed = json.loads(line[start:].strip())
                        if isinstance(parsed, dict):
                            parsed_log.append(parsed)
                    except json.JSONDecodeError:
                        continue
        except (OSError, UnicodeDecodeError) as exc:
            raise FileOperationError(self._log_path, str(exc)) from exc

        return parsed_log[-limit:]

    def clear_logs(self) -> None:
        """Delete the audit log file if it exists."""
        if self._log_path.is_dir():
            raise FileOperationError(self._log_path, "Path is a directory.")
        try:
            self._log_path.unlink(missing_ok=True)
        except OSError as exc:
            raise FileOperationError(self._log_path, str(exc)) from exc
