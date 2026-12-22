"""SQLite persistence for Sentinel settings and exclusions."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from app_paths import default_database_path
from .models import ApplicationSettings, ExclusionEntry, ScanSettings


class SettingsStoreError(Exception):
    """A settings database operation failed safely."""


class SettingsStore:
    """Store application preferences, scan preferences and exclusions."""

    def __init__(self, database_path: Path | str | None = None) -> None:
        if database_path is None:
            database_path = default_database_path("sentinel_settings.db")
        self.database_path = Path(database_path).resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS application_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS monitored_folder (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    path TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS exclusions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL CHECK (kind IN ('FILE', 'FOLDER')),
                    path TEXT NOT NULL UNIQUE
                );
                """
            )
            defaults = {
                "show_status_notifications": "true",
                "confirm_quarantine": "true",
                "confirm_restore": "true",
                "confirm_permanent_delete": "true",
            }
            for key, value in defaults.items():
                connection.execute(
                    "INSERT OR IGNORE INTO application_settings (key, value) VALUES (?, ?)",
                    (key, value),
                )
            scan_defaults = {"skip_symlinks": "true", "verify_hashes": "true"}
            for key, value in scan_defaults.items():
                connection.execute(
                    "INSERT OR IGNORE INTO scan_settings (key, value) VALUES (?, ?)",
                    (key, value),
                )
            connection.commit()
        except sqlite3.Error as exc:
            raise SettingsStoreError(f"Could not initialize settings database: {exc}") from exc
        finally:
            connection.close()

    @staticmethod
    def _bool(value: str) -> bool:
        return value.lower() == "true"

    def get_application_settings(self) -> ApplicationSettings:
        connection = self._connect()
        try:
            rows = connection.execute("SELECT key, value FROM application_settings").fetchall()
            values = {row["key"]: row["value"] for row in rows}
            return ApplicationSettings(
                show_status_notifications=self._bool(values.get("show_status_notifications", "true")),
                confirm_quarantine=self._bool(values.get("confirm_quarantine", "true")),
                confirm_restore=self._bool(values.get("confirm_restore", "true")),
                confirm_permanent_delete=self._bool(values.get("confirm_permanent_delete", "true")),
            )
        except sqlite3.Error as exc:
            raise SettingsStoreError(f"Could not read application settings: {exc}") from exc
        finally:
            connection.close()

    def save_application_settings(self, settings: ApplicationSettings) -> None:
        values = {
            "show_status_notifications": str(settings.show_status_notifications).lower(),
            "confirm_quarantine": str(settings.confirm_quarantine).lower(),
            "confirm_restore": str(settings.confirm_restore).lower(),
            "confirm_permanent_delete": str(settings.confirm_permanent_delete).lower(),
        }
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            for key, value in values.items():
                connection.execute(
                    "INSERT OR REPLACE INTO application_settings (key, value) VALUES (?, ?)",
                    (key, value),
                )
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise SettingsStoreError(f"Could not save application settings: {exc}") from exc
        finally:
            connection.close()

    def get_scan_settings(self) -> ScanSettings:
        connection = self._connect()
        try:
            rows = connection.execute("SELECT key, value FROM scan_settings").fetchall()
            values = {row["key"]: row["value"] for row in rows}
            return ScanSettings(
                skip_symlinks=self._bool(values.get("skip_symlinks", "true")),
                verify_hashes=self._bool(values.get("verify_hashes", "true")),
            )
        except sqlite3.Error as exc:
            raise SettingsStoreError(f"Could not read scan settings: {exc}") from exc
        finally:
            connection.close()

    def save_scan_settings(self, settings: ScanSettings) -> None:
        values = {
            "skip_symlinks": str(settings.skip_symlinks).lower(),
            "verify_hashes": str(settings.verify_hashes).lower(),
        }
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            for key, value in values.items():
                connection.execute(
                    "INSERT OR REPLACE INTO scan_settings (key, value) VALUES (?, ?)",
                    (key, value),
                )
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise SettingsStoreError(f"Could not save scan settings: {exc}") from exc
        finally:
            connection.close()

    def get_monitored_folder(self) -> str:
        connection = self._connect()
        try:
            row = connection.execute("SELECT path FROM monitored_folder WHERE id = 1").fetchone()
            return row["path"] if row is not None else ""
        except sqlite3.Error as exc:
            raise SettingsStoreError(f"Could not read monitored folder: {exc}") from exc
        finally:
            connection.close()

    def save_monitored_folder(self, path: str) -> None:
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            connection.execute(
                "INSERT OR REPLACE INTO monitored_folder (id, path) VALUES (1, ?)",
                (path,),
            )
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise SettingsStoreError(f"Could not save monitored folder: {exc}") from exc
        finally:
            connection.close()

    def add_exclusion(self, kind: str, path: str) -> ExclusionEntry:
        if kind not in {"FILE", "FOLDER"}:
            raise SettingsStoreError("Invalid exclusion type.")
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            cursor = connection.execute(
                "INSERT OR IGNORE INTO exclusions (kind, path) VALUES (?, ?)",
                (kind, path),
            )
            connection.commit()
            if cursor.rowcount == 0:
                raise SettingsStoreError("That exclusion is already configured.")
            row = connection.execute(
                "SELECT id, kind, path FROM exclusions WHERE kind = ? AND path = ?",
                (kind, path),
            ).fetchone()
            if row is None:
                raise SettingsStoreError("Exclusion was saved but could not be reloaded.")
            return ExclusionEntry(id=int(row["id"]), kind=row["kind"], path=row["path"])
        except sqlite3.Error as exc:
            connection.rollback()
            raise SettingsStoreError(f"Could not save exclusion: {exc}") from exc
        finally:
            connection.close()

    def list_exclusions(self) -> list[ExclusionEntry]:
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT id, kind, path FROM exclusions ORDER BY kind, path"
            ).fetchall()
            return [ExclusionEntry(id=int(row["id"]), kind=row["kind"], path=row["path"]) for row in rows]
        except sqlite3.Error as exc:
            raise SettingsStoreError(f"Could not read exclusions: {exc}") from exc
        finally:
            connection.close()

    def remove_exclusion(self, exclusion_id: int) -> None:
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            connection.execute("DELETE FROM exclusions WHERE id = ?", (exclusion_id,))
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise SettingsStoreError(f"Could not remove exclusion: {exc}") from exc
        finally:
            connection.close()

    def reset(self) -> None:
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            connection.execute("DELETE FROM application_settings")
            connection.execute("DELETE FROM scan_settings")
            connection.execute("DELETE FROM exclusions")
            connection.execute("DELETE FROM monitored_folder")
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise SettingsStoreError(f"Could not reset settings: {exc}") from exc
        finally:
            connection.close()
        self._initialize()
