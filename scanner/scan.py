"""File and recursive folder scanning using local SHA-256 signatures."""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from .detection import DEFAULT_SIGNATURES_PATH, SignatureDatabaseError, detect_hash, load_signatures


class ScanStatus(str, Enum):
    """The result of checking one file against the local signatures."""

    DETECTED = "DETECTED"
    NO_KNOWN_MATCH = "NO_KNOWN_MATCH"
    ERROR = "ERROR"
    EXCLUDED = "EXCLUDED"


@dataclass(frozen=True)
class ScanRecord:
    """A result for one file or a path that could not be scanned."""

    path: str
    status: ScanStatus
    sha256: str = ""
    detection_name: str = ""
    error: str = ""


@dataclass(frozen=True)
class ScanReport:
    """Aggregate counts and results from one file or folder scan."""

    root_path: str
    records: tuple[ScanRecord, ...]
    duration_seconds: float

    @property
    def files_scanned(self) -> int:
        """Number of readable, non-excluded files whose contents were hashed."""
        return sum(record.status not in (ScanStatus.ERROR, ScanStatus.EXCLUDED) for record in self.records)

    @property
    def threats_detected(self) -> int:
        return sum(record.status is ScanStatus.DETECTED for record in self.records)

    @property
    def errors(self) -> int:
        return sum(record.status is ScanStatus.ERROR for record in self.records)

    @property
    def excluded(self) -> int:
        return sum(record.status is ScanStatus.EXCLUDED for record in self.records)


ProgressCallback = Callable[[int, int, ScanRecord], None]
_CHUNK_SIZE = 1024 * 1024


def _is_link_or_junction(path: Path) -> bool:
    """Check symlinks and, where supported, Windows directory junctions."""
    is_junction = getattr(path, "is_junction", None)
    return bool(path.is_symlink() or (callable(is_junction) and is_junction()))


def scan_file(
    path: Path | str,
    signatures_path: Path | str = DEFAULT_SIGNATURES_PATH,
    excluded_file_paths: tuple[Path | str, ...] = (),
    excluded_folder_paths: tuple[Path | str, ...] = (),
) -> ScanRecord:
    """Hash and check one regular file; return ERROR for unreadable paths.

    Symbolic links are skipped to avoid following a link outside the selected
    scan scope. Directories are not treated as files.
    """
    file_path = Path(path)
    try:
        if _path_is_excluded(file_path, excluded_file_paths, excluded_folder_paths):
            return ScanRecord(str(file_path), ScanStatus.EXCLUDED, error="Skipped because it matches a configured exclusion.")
        if _is_link_or_junction(file_path):
            return ScanRecord(str(file_path), ScanStatus.ERROR, error="Symbolic links are skipped.")
        if not file_path.is_file():
            return ScanRecord(str(file_path), ScanStatus.ERROR, error="Path is not a regular file.")

        signatures = load_signatures(signatures_path)
        return _scan_file_with_signatures(file_path, signatures)
    except (OSError, PermissionError, SignatureDatabaseError) as exc:
        return ScanRecord(str(file_path), ScanStatus.ERROR, error=str(exc))


def _scan_file_with_signatures(file_path: Path, signatures: dict[str, str]) -> ScanRecord:
    """Hash one regular file using an already loaded signature mapping."""
    try:
        if _is_link_or_junction(file_path):
            return ScanRecord(str(file_path), ScanStatus.ERROR, error="Symbolic links are skipped.")
        if not file_path.is_file():
            return ScanRecord(str(file_path), ScanStatus.ERROR, error="Path is not a regular file.")

        hasher = hashlib.sha256()
        with file_path.open("rb") as file_handle:
            while chunk := file_handle.read(_CHUNK_SIZE):
                hasher.update(chunk)
        file_hash = hasher.hexdigest()
        detection_name = detect_hash(file_hash, signatures)
        if detection_name is not None:
            return ScanRecord(str(file_path), ScanStatus.DETECTED, file_hash, detection_name)
        return ScanRecord(str(file_path), ScanStatus.NO_KNOWN_MATCH, file_hash)
    except OSError as exc:
        return ScanRecord(str(file_path), ScanStatus.ERROR, error=str(exc))


def scan_folder(
    folder: Path | str,
    signatures_path: Path | str = DEFAULT_SIGNATURES_PATH,
    progress_callback: ProgressCallback | None = None,
    excluded_file_paths: tuple[Path | str, ...] = (),
    excluded_folder_paths: tuple[Path | str, ...] = (),
) -> ScanReport:
    """Recursively scan regular files under a selected folder.

    Symlinked files and directories are skipped. Files that cannot be listed or
    read are reported as errors. This function only scans the supplied folder;
    it never selects system folders on its own.
    """
    root = Path(folder)
    started = time.monotonic()
    records: list[ScanRecord] = []

    if _is_link_or_junction(root):
        record = ScanRecord(str(root), ScanStatus.ERROR, error="Symbolic links are skipped.")
        records.append(record)
        if progress_callback is not None:
            progress_callback(1, 1, record)
        return ScanReport(str(root), tuple(records), time.monotonic() - started)
    if not root.is_dir():
        record = ScanRecord(str(root), ScanStatus.ERROR, error="Selected path is not a folder.")
        records.append(record)
        if progress_callback is not None:
            progress_callback(1, 1, record)
        return ScanReport(str(root), tuple(records), time.monotonic() - started)

    # os.walk does not follow directory symlinks. Its onerror callback captures
    # folders that cannot be listed instead of silently ignoring them. Gather
    # paths first so the progress callback can report a real total.
    walk_errors: list[OSError] = []

    def record_walk_error(error: OSError) -> None:
        walk_errors.append(error)

    file_paths: list[Path] = []
    for current_root, directories, filenames in os.walk(root, topdown=True, onerror=record_walk_error, followlinks=False):
        current_path = Path(current_root)
        directories[:] = [
            directory
            for directory in directories
            if not _is_link_or_junction(current_path / directory)
        ]
        file_paths.extend(current_path / filename for filename in filenames)

    try:
        signatures = load_signatures(signatures_path)
        signature_error = ""
    except SignatureDatabaseError as exc:
        signatures = {}
        signature_error = str(exc)

    total_items = len(file_paths) + len(walk_errors)
    for file_path in file_paths:
        if _path_is_excluded(file_path, excluded_file_paths, excluded_folder_paths):
            record = ScanRecord(str(file_path), ScanStatus.EXCLUDED, error="Skipped because it matches a configured exclusion.")
        elif signature_error:
            record = ScanRecord(str(file_path), ScanStatus.ERROR, error=signature_error)
        else:
            record = _scan_file_with_signatures(file_path, signatures)
        records.append(record)
        if progress_callback is not None:
            progress_callback(len(records), total_items, record)

    for error in walk_errors:
        records.append(ScanRecord(str(error.filename or root), ScanStatus.ERROR, error=str(error)))
        if progress_callback is not None:
            progress_callback(len(records), total_items, records[-1])

    return ScanReport(str(root), tuple(records), time.monotonic() - started)


def _path_is_excluded(
    path: Path,
    excluded_file_paths: tuple[Path | str, ...],
    excluded_folder_paths: tuple[Path | str, ...],
) -> bool:
    """Match exact file exclusions and folder ancestry exclusions safely."""
    try:
        candidate = path.expanduser().resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    candidate_key = os.path.normcase(str(candidate))

    for excluded in excluded_file_paths:
        try:
            excluded_path = Path(excluded).expanduser().resolve(strict=False)
            if os.path.normcase(str(excluded_path)) == candidate_key:
                return True
        except (OSError, RuntimeError):
            continue

    for excluded in excluded_folder_paths:
        try:
            excluded_folder = Path(excluded).expanduser().resolve(strict=False)
            candidate.relative_to(excluded_folder)
            return True
        except (OSError, RuntimeError, ValueError):
            continue
    return False
