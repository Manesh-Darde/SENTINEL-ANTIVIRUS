"""Validated settings and exclusion operations for Sentinel."""

from __future__ import annotations

import os
from pathlib import Path

from .models import ApplicationSettings, ExclusionEntry, ScanSettings
from .settings_store import SettingsStore, SettingsStoreError


class SettingsValidationError(SettingsStoreError):
    """A user-supplied settings or exclusion value is unsafe or invalid."""


class SettingsManager:
    """Validate paths and provide the application settings API."""

    def __init__(self, database_path: Path | str | None = None) -> None:
        self.store = SettingsStore(database_path)

    def get_application_settings(self) -> ApplicationSettings:
        return self.store.get_application_settings()

    def save_application_settings(self, settings: ApplicationSettings) -> None:
        self.store.save_application_settings(settings)

    def get_scan_settings(self) -> ScanSettings:
        return self.store.get_scan_settings()

    def save_scan_settings(self, settings: ScanSettings) -> None:
        self.store.save_scan_settings(settings)

    def get_monitored_folder(self) -> str:
        return self.store.get_monitored_folder()

    def set_monitored_folder(self, path: str) -> str:
        normalized = self.validate_folder(path, allow_missing=False)
        self.store.save_monitored_folder(normalized)
        return normalized

    def clear_monitored_folder(self) -> None:
        self.store.save_monitored_folder("")

    def get_exclusions(self) -> list[ExclusionEntry]:
        return self.store.list_exclusions()

    def add_file_exclusion(self, path: str) -> ExclusionEntry:
        normalized = self.validate_file(path)
        return self.store.add_exclusion("FILE", normalized)

    def add_folder_exclusion(self, path: str) -> ExclusionEntry:
        normalized = self.validate_folder(path, allow_missing=False)
        return self.store.add_exclusion("FOLDER", normalized)

    def remove_exclusion(self, exclusion_id: int) -> None:
        self.store.remove_exclusion(exclusion_id)

    def reset(self) -> None:
        self.store.reset()

    def get_file_exclusion_paths(self) -> tuple[Path, ...]:
        return tuple(
            Path(entry.path)
            for entry in self.get_exclusions()
            if entry.kind == "FILE"
        )

    def get_folder_exclusion_paths(self) -> tuple[Path, ...]:
        return tuple(
            Path(entry.path)
            for entry in self.get_exclusions()
            if entry.kind == "FOLDER"
        )

    def is_file_excluded(self, path: Path | str) -> bool:
        try:
            candidate = Path(path).expanduser().resolve(strict=False)
        except (OSError, RuntimeError):
            return False
        candidate_key = os.path.normcase(str(candidate))
        return any(
            os.path.normcase(str(excluded.resolve(strict=False))) == candidate_key
            for excluded in self.get_file_exclusion_paths()
        )

    def is_folder_excluded(self, path: Path | str) -> bool:
        try:
            candidate = Path(path).expanduser().resolve(strict=False)
        except (OSError, RuntimeError):
            return False
        for excluded in self.get_folder_exclusion_paths():
            try:
                excluded_resolved = excluded.resolve(strict=False)
                candidate.relative_to(excluded_resolved)
                return True
            except (ValueError, OSError, RuntimeError):
                continue
        return False

    def is_excluded(self, path: Path | str) -> bool:
        return self.is_file_excluded(path) or self.is_folder_excluded(path)

    def validate_file(self, path: str) -> str:
        return self._validate_existing_path(path, folder=False)

    def validate_folder(self, path: str, allow_missing: bool = False) -> str:
        return self._validate_existing_path(path, folder=True, allow_missing=allow_missing)

    def _validate_existing_path(self, path: str, folder: bool, allow_missing: bool = False) -> str:
        if not path or "\x00" in path:
            raise SettingsValidationError("The selected path is invalid.")
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            raise SettingsValidationError("Exclusions must use absolute paths.")
        if ".." in candidate.parts:
            raise SettingsValidationError("Path traversal is not allowed.")
        if candidate.is_symlink():
            raise SettingsValidationError("Symbolic links are not allowed as exclusion roots.")

        is_junction = getattr(candidate, "is_junction", None)
        if callable(is_junction) and bool(is_junction()):
            raise SettingsValidationError("Windows junctions are not allowed as exclusion roots.")

        try:
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise SettingsValidationError(f"Could not resolve the selected path: {exc}") from exc

        if not allow_missing:
            if not resolved.exists():
                raise SettingsValidationError("The selected path does not exist.")
            if folder and not resolved.is_dir():
                raise SettingsValidationError("The selected folder is not a directory.")
            if not folder and not resolved.is_file():
                raise SettingsValidationError("The selected file is not a regular file.")

        if self._has_linked_component(resolved):
            raise SettingsValidationError("The selected path contains a symbolic link or junction.")
        return os.path.normcase(str(resolved))

    @staticmethod
    def _has_linked_component(path: Path) -> bool:
        current = path
        while True:
            is_junction = getattr(current, "is_junction", None)
            if current.is_symlink() or (callable(is_junction) and bool(is_junction())):
                return True
            if current.parent == current:
                return False
            current = current.parent
