"""Load and validate Sentinel's local SHA-256 signature list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from app_paths import resource_path

DEFAULT_SIGNATURES_PATH = resource_path("data", "signatures.json")


class SignatureDatabaseError(Exception):
    """Raised when the local signatures file is missing or malformed."""


def load_signatures(path: Path | str = DEFAULT_SIGNATURES_PATH) -> dict[str, str]:
    """Return SHA-256-to-name mappings from a JSON signature file.

    Expected format: {"signatures": [{"sha256": "64 hex chars", "name": "..."}]}.
    Hashes are normalized to lowercase. Invalid entries are rejected so a bad
    database cannot silently give misleading scan results.
    """
    signature_path = Path(path)
    try:
        raw_data = json.loads(signature_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SignatureDatabaseError(f"Could not read signatures from {signature_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise SignatureDatabaseError("Signature database must be a JSON object.")
    database = cast(dict[str, object], raw_data)
    entries = database.get("signatures")
    if not isinstance(entries, list):
        raise SignatureDatabaseError("Signature database must contain a 'signatures' list.")

    signatures: dict[str, str] = {}
    for index, entry in enumerate(cast(list[object], entries)):
        if not isinstance(entry, dict):
            raise SignatureDatabaseError(f"Signature entry {index + 1} must be an object.")
        signature = cast(dict[str, object], entry)
        file_hash = signature.get("sha256")
        name = signature.get("name")
        if not isinstance(file_hash, str) or len(file_hash) != 64:
            raise SignatureDatabaseError(f"Signature entry {index + 1} has an invalid SHA-256 hash.")
        normalized_hash = file_hash.lower()
        if any(character not in "0123456789abcdef" for character in normalized_hash):
            raise SignatureDatabaseError(f"Signature entry {index + 1} has a non-hexadecimal SHA-256 hash.")
        if not isinstance(name, str) or not name.strip():
            raise SignatureDatabaseError(f"Signature entry {index + 1} has no detection name.")
        signatures[normalized_hash] = name.strip()
    return signatures


def detect_hash(file_hash: str, signatures: dict[str, str]) -> str | None:
    """Return the matching detection name, or None when no signature matches."""
    return signatures.get(file_hash.lower())
