# Apsogos

A modular, extensible Python encryption framework built around strict type boundaries, a plugin-style **Protocol Registry** pattern, composed infrastructure services, and domain-specific error handling.

---

## Architecture Overview

Apsogos enforces a strict **inward-only dependency flow** (`cli.py` → `program.py` → `services/` & `core/`). The cryptographic core has zero `print()`, `input()`, `json`, or file-system side effects.

* **Core Engine (`src/apsogos/core/`)** — Pure, stateless cryptographic primitives, contracts, and serialization boundaries.
  * `exceptions.py` — Unified domain exception hierarchy (`ApsogosError`, `UnknownProtocolError`, `InvalidKeyError`, `CorruptedCiphertextError`, `FileOperationError`, `ProtocolLoadError`) so upper layers never leak raw Python tracebacks.
  * `protocol.py` — Defines the `EncryptionProtocol` Abstract Base Class (ABC) and `ProtocolRegistry` for normalized, case-insensitive cipher registration, lookup, and input validation.
  * `armor.py` — Stateless two-stage serialization helpers (`text_to_bytes`, `bytes_to_text`, `armor_bytes`, `unarmor_bytes`) bridging UTF-8 strings and ASCII Base64 payloads.
* **Ciphers (`src/apsogos/ciphers/`)** — Concrete cipher implementations adhering to the `EncryptionProtocol` contract *(Gate 4)*.
* **State (`src/apsogos/state.py`)** — `StateManager` managing persistent user preferences (`active_protocol`, `recursion_depth`) and sanitized operation `history` in `~/.apsogos/state.json`.
* **Services (`src/apsogos/services/`)** — Composed infrastructure collaborators that handle disk I/O and operational logging:
  * `file_handler.py` — `FileHandler` for safe UTF-8 file reading/writing with overwrite protection, directory guards, and `FileOperationError` wrapping.
  * `log_parser.py` — `AuditLogger` for append-only **JSON Lines (JSONL)** event logging in `~/.apsogos/audit.log` with a strict zero-knowledge boundary (never logs keys, passphrases, plaintext, or ciphertext).
* **Application & CLI (`src/apsogos/program.py`, `src/apsogos/cli.py`)** — `EncryptionProgram` facade wiring `core/` and `services/` together via composition, and the terminal UI layer where `print()`, `input()`, and `getpass()` live.

---

## Project Structure

### Repository Layout (Tracked by Git)

```text
encryption_program_2.0/
├── pyproject.toml
├── .gitignore
├── README.md
├── src/
│   └── apsogos/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── program.py
│       ├── state.py
│       ├── ciphers/
│       ├── core/
│       │   ├── __init__.py
│       │   ├── exceptions.py
│       │   ├── protocol.py
│       │   └── armor.py
│       └── services/
│           ├── __init__.py
│           ├── file_handler.py
│           └── log_parser.py
└── tests/
    ├── test_armor.py
    ├── test_protocol.py
    ├── test_state.py
    └── test_audit_logger.py
```

### Runtime User Directory (Outside the Repo, Untracked)

Created lazily on first write inside the user's home directory (`Path.home() / ".apsogos"`):

```text
~/.apsogos/
├── state.json          # Mutable current truth (active_protocol, recursion_depth, history)
└── audit.log           # Immutable append-only JSONL operational audit trail
```

> Keeping runtime state outside the repository ensures preferences work from any working directory, survive reinstalls, and never pollute `git status`.

---

## Getting Started

### Prerequisites

* Python 3.11+ (tested on Python 3.15.2)
* `pip` and `venv`

### Installation (Editable Development Mode)

Clone the repository and enter the project directory:

```bash
git clone [https://github.com/imperiumBEN/encryption_program_Learning](https://github.com/imperiumBEN/encryption_program_Learning)
cd encryption_program_2.0
```

Create and activate a virtual environment:

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux / Git Bash:**

```bash
python -m venv .venv
source .venv/bin/activate
```

Install the package in editable mode with dev dependencies:

```bash
pip install -e ".[dev]"
```

### Running Tests

Run the full automated suite from the project root (inside your activated `.venv`):

```bash
python -m pytest -v
```

All filesystem tests use pytest's built-in `tmp_path` fixture so your real `~/.apsogos/` files are never touched.

---

## Core API Quick Reference

### Serialization Boundary (`apsogos.core.armor`)

```python
from apsogos.core.armor import (
    armor_bytes,
    bytes_to_text,
    text_to_bytes,
    unarmor_bytes,
)

raw = text_to_bytes("Secret message")
armored = armor_bytes(raw)            # Safe ASCII Base64 string
restored_raw = unarmor_bytes(armored)
plaintext = bytes_to_text(restored_raw)
```

### Protocol Contract (`apsogos.core.protocol`)

All ciphers subclass `EncryptionProtocol` and register into `ProtocolRegistry`:

* **Normalized Slugs:** Protocol names are stripped and lowercased automatically on registration, lookup, and `in` checks.
* **Input Guardrails:** `_validates_inputs(key, recursion_depth)` enforces non-empty string keys and recursion depths within `[1, 5]`.
* **Fail-Fast Registration:** `register()` validates `isinstance(protocol, EncryptionProtocol)` before reading `protocol.name`.

### Persistent State & Audit Logging

* **`StateManager` (`apsogos.state`):** Loads `~/.apsogos/state.json` safely on startup (falling back to defaults if missing or corrupted) and persists changes only when validated mutators (`set_protocol`, `set_recursion_depth`, `record_operation`, `clear_history`) are called.
* **`AuditLogger` (`apsogos.services.log_parser`):** Records 6 sanitized metadata keys (`timestamp`, `action`, `protocol`, `recursion_depth`, `byte_length`, `status`) as compact single-line JSONL records via `log_event()`, supports resilient tail reading via `read_logs(limit=20)`, and wipes logs safely via `clear_logs()`.

---

## Gotcha Moments & Lessons Learned

Real bugs and architectural lessons caught while building Gates 0–3:

1. **In Python, `bool` is a subclass of `int`:**
   * `isinstance(True, int)` evaluates to `True`, and `True == 1`. Always check `isinstance(value, bool)` explicitly *before* checking `isinstance(value, int)` and value bounds (`1 <= depth <= 5`, `byte_length >= 0`).
2. **Type → Normalize → Validate order matters:**
   * Checking `action not in VALID_ACTIONS` *before* calling `.strip().lower()` rejects valid inputs like `" ENCRYPT "`.
   * Checking `byte_length < 0` *before* verifying it is an `int` crashes with `TypeError` on strings instead of raising `ValueError`.
   * Checking `protocol.name` *before* `isinstance(protocol, EncryptionProtocol)` throws `AttributeError` when someone registers a string or an uninstantiated class.
3. **Boolean `and` vs. `or` in guard clauses:**
   * Writing `isinstance(x, bool) and not isinstance(x, int) and not (1 <= x <= 5)` can never be `True` simultaneously. Rejection guards must use `or`.
4. **JSON (`state.json`) vs. JSON Lines (`audit.log`):**
   * `state.json` is overwritten as one formatted JSON object (`indent=2`).
   * `audit.log` is **append-only** (`"a"` mode) with one compact `json.dumps(entry) + "\n"` per line. Pretty-printing with `indent=2` breaks line-by-line parsing.
5. **Two-layer error handling in `AuditLogger.read_logs()`:**
   * File-level failures (`OSError`, `UnicodeDecodeError`) belong in the *outer* `try/except` and raise `FileOperationError`.
   * Line-level corruption (`json.JSONDecodeError`) belongs in the *inner* `try/except` inside the `for line in audit:` loop and uses `continue` so one bad line never crashes the entire log reader.
6. **`file.readlines(limit)` limits bytes, not lines:**
   * Passing `limit=20` to `audit.readlines(20)` reads roughly 20 *bytes* (less than one JSON record). Slice the resulting list (`parsed_log[-limit:]`) instead.
7. **Keep `__init__` non-destructive and lazy:**
   * Calling `self.clear_logs()` inside `AuditLogger.__init__()` silently wipes the entire audit trail on every restart. Similarly, don't create empty `state.json` or `audit.log` files until a real write happens.
8. **Empty plaintext (`0` bytes) is valid:**
   * Encrypting `""` yields `0` bytes, so `byte_length` validation must reject `< 0`, not `<= 0`.
9. **Check `is_dir()` before `not overwrite`:**
   * Writing text to a directory path is illegal even when `overwrite=True`. Also avoid inverting the check (`if not path.is_dir():` rejects every regular file).
10. **Watch the `src/` editable install & `.venv`:**
    * Running `python -m pytest` outside an activated `.venv` silently hits the global Python install. Always activate `.venv` (or run `.\.venv\Scripts\python.exe -m pytest -v`).
    * After moving modules under `src/apsogos/`, re-run `pip install -e ".[dev]"` and match import filenames exactly (e.g., `from apsogos.services.log_parser import AuditLogger`).
11. **Stale `.git/index.lock` on Windows:**
    * Killing a terminal while Git awaits a commit message leaves `.git/index.lock` behind. Verify no `git` process is running, remove the lock file, and always pass `-m "message"` to `git commit`.

---

## Development Roadmap

* [x] **Gate 0 — Project Scaffold:** `src/` layout, PEP 621 `pyproject.toml`, `.gitignore`, editable install, and Git setup.
* [x] **Gate 1 — Core Foundation:** Domain exceptions, `EncryptionProtocol` ABC, `ProtocolRegistry`, UTF-8/Base64 `armor.py`, and unit tests.
* [x] **Gate 2 — Persistent State (`StateManager`):** Active protocol tracking, recursion depth validation, sanitized history, and `~/.apsogos/state.json` recovery.
* [~] **Gate 3 — Coordinator & Services:**
  * [x] `FileHandler` (`src/apsogos/services/file_handler.py`)
  * [x] `AuditLogger` (`src/apsogos/services/log_parser.py`) & `tests/test_audit_logger.py`
  * [ ] `EncryptionProgram` (`src/apsogos/program.py`) — facade wiring `ProtocolRegistry`, `StateManager`, `FileHandler`, and `AuditLogger`
  * [ ] Integration tests (`tests/test_program_integration.py`) — end-to-end string/file round-trips and cross-restart persistence
* [ ] **Gate 4 — Custom Cipher Ladder (`src/apsogos/ciphers/`):**
  * [ ] `tier1_affine.py` — Key-scheduled Dynamic Affine cipher over $\mathbb{Z}_{256}$ with odd $a_i$ and ciphertext feedback chaining
  * [ ] `tier2_enigma.py` — Key-seeded byte plugboard + 3 odometer-stepping rotors
  * [ ] `tier3_spn.py` — PKCS#7 block padding, S-Box substitution, P-Box permutation, and block chaining
* [ ] **Gate 5 — CLI Interface & Polish:** Interactive menu (`cli.py`), clean `ApsogosError` rendering, final docs, and tag `v0.1.0`.
