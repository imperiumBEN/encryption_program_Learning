Apsogos

A modular, extensible Python encryption framework built around strict type boundaries, a plugin-style Protocol Registry pattern, and domain-specific error handling.

Architecture Overview

Apsogos enforces a strict separation between pure cryptographic byte operations and user-facing I/O:

Core Engine (src/apsogos/core/) — Pure, stateless cryptographic primitives and contracts. Zero print(), input(), or file-system side effects.

exceptions.py — Unified domain exception hierarchy (InvalidKeyError, UnknownProtocolError, CorruptedCiphertextError) so upper layers never leak raw Python tracebacks.

protocol.py — Defines the EncryptionProtocol Abstract Base Class (ABC) and ProtocolRegistry for case-insensitive cipher registration, lookup, and input validation.

armor.py — Stateless serialization helpers (text_to_bytes, bytes_to_text, armor_bytes, unarmor_bytes) bridging UTF-8 strings and Base64-armored binary payloads.

Ciphers (src/apsogos/ciphers/) — Concrete cipher implementations adhering to the EncryptionProtocol contract.

Application & CLI (src/apsogos/program.py, src/apsogos/cli.py) — Orchestrates user sessions, state management, and terminal rendering.

Project Structure

encryption_program_2.0/
├── pyproject.toml
├── requirements.txt
├── README.md
├── src/
│   └── apsogos/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── program.py
│       ├── ciphers/
│       └── core/
│           ├── __init__.py
│           ├── exceptions.py
│           ├── protocol.py
│           └── armor.py
└── tests/
    ├── test_armor.py
    └── test_protocol.py


Getting Started

Prerequisites

Python 3.11+

pip and venv

Installation (Editable Development Mode)

Clone the repository and enter the project directory:

git clone <https://github.com/imperiumBEN/encryption_program_Learning>
cd encryption_program_2.0


Create and activate a virtual environment:

Windows (PowerShell):

python -m venv .venv
.\.venv\Scripts\Activate.ps1


macOS / Linux / Git Bash:

python -m venv .venv
source .venv/bin/activate


Install the package in editable mode with dev dependencies:

pip install -e ".[dev]"


Running Tests

Apsogos uses pytest to verify core contracts, Base64 armor round-trips, and exception boundaries. Run the full suite from the project root:

python -m pytest -v


Core API Quick Reference

Serialization Boundary (apsogos.core.armor)

from apsogos.core.armor import (
    armor_bytes,
    bytes_to_text,
    text_to_bytes,
    unarmor_bytes,
)

raw = text_to_bytes("Secret message")
armored = armor_bytes(raw)          # Safe ASCII Base64 string
restored_raw = unarmor_bytes(armored)
plaintext = bytes_to_text(restored_raw)


Protocol Contract (apsogos.core.protocol)

All ciphers subclass EncryptionProtocol and register into ProtocolRegistry:

Normalized Slugs: Protocol names are stripped and lowercased automatically on registration and lookup.

Input Guardrails: _validates_inputs(key, recursion_depth) enforces non-empty string keys and recursion depths within [1, 5].

Development Roadmap

[x] Gate 1 — Core Foundation: Domain exceptions, EncryptionProtocol ABC, ProtocolRegistry, UTF-8/Base64 armor.py, and unit tests.

[ ] Gate 2 — Session & State (StateManager): Active protocol tracking, key lifecycle management, and history/state persistence.

[ ] Gate 3 — Cipher Implementations: Concrete encryption algorithms registered into ProtocolRegistry.

[ ] Gate 4 — CLI Interface: Interactive command loop and clean error rendering.
