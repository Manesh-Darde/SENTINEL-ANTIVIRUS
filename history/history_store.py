"""SQLite storage and filtering for SENTINEL scan history."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app_paths import default_database_path
from scanner.scan import ScanRecord

from .models import HistoryRecord


VALID_SCAN_SOURCES = {
    "FILE_SCANNER",
    "QUICK_SCAN",
    "CUSTOM_SCAN",
    "REAL_TIME_MONITORING",
}
VALID_SCAN_STATUSES = {"DETECTED", "NO_KNOWN_MATCH", "ERROR"}


class HistoryStoreError(Exception):
    """The scan-history database could not complete a safe operation."""


class HistoryStore:
    """Persist completed ScanRecord results in a separate SQLite database."""

    def __init__(self, database_path: Path | str | None = None) -> None:
        if database_path is None:
            database_path = default_database_path("sentinel_history.db")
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
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    scan_status TEXT NOT NULL,
                    detection_name TEXT NOT NULL,
                    scan_source TEXT NOT NULL,
                    scan_timestamp TEXT NOT NULL,
                    error_message TEXT NOT NULL,
                    dedupe_key TEXT
                )
                """
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_history_dedupe_key "
                "ON scan_history(dedupe_key) WHERE dedupe_key IS NOT NULL"
            )
            connection.commit()
        finally:
            connection.close()

    def add(self, record: ScanRecord, scan_source: str) -> HistoryRecord | None:
        """Save a completed result once; repeated equivalent Qt signals are ignored."""
        status = record.status.value
        if status not in VALID_SCAN_STATUSES:
            raise HistoryStoreError("Only completed scan statuses may be stored.")
        if scan_source not in VALID_SCAN_SOURCES:
            raise HistoryStoreError("Invalid scan source.")

        file_path = str(Path(record.path).expanduser().absolute())
        filename = Path(file_path).name or file_path
        timestamp = datetime.now(timezone.utc).isoformat()

        minute = timestamp[:16]
        dedupe_text = "|".join((scan_source, file_path, record.sha256.lower(), status, minute))
        dedupe_key = hashlib.sha256(dedupe_text.encode("utf-8")).hexdigest()

        try:
            connection = self._connect()
        except sqlite3.Error as exc:
            raise HistoryStoreError(f"Could not save scan history: {exc}") from exc
        try:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO scan_history
                    (filename, file_path, sha256, scan_status, detection_name,
                     scan_source, scan_timestamp, error_message, dedupe_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    filename,
                    file_path,
                    record.sha256.lower(),
                    status,
                    record.detection_name,
                    scan_source,
                    timestamp,
                    record.error,
                    dedupe_key,
                ),
            )
            connection.commit()
            if cursor.rowcount == 0:
                return None
            record_id = cursor.lastrowid
            if record_id is None:
                return None
            return HistoryRecord(
                id=int(record_id),
                filename=filename,
                file_path=file_path,
                sha256=record.sha256.lower(),
                scan_status=status,
                detection_name=record.detection_name,
                scan_source=scan_source,
                scan_timestamp=timestamp,
                error_message=record.error,
            )
        except sqlite3.Error as exc:
            raise HistoryStoreError(f"Could not save scan history: {exc}") from exc
        finally:
            connection.close()

    def list_records(
        self,
        search: str = "",
        status: str = "ALL",
        from_date: str = "",
        to_date: str = "",
    ) -> list[HistoryRecord]:
        conditions: list[str] = []
        parameters: list[str] = []

        if search.strip():
            conditions.append("(filename LIKE ? ESCAPE '\\' OR file_path LIKE ? ESCAPE '\\')")
            escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{escaped}%"
            parameters.extend((pattern, pattern))
        if status != "ALL":
            if status not in VALID_SCAN_STATUSES:
                raise HistoryStoreError("Invalid scan-status filter.")
            conditions.append("scan_status = ?")
            parameters.append(status)
        if from_date:
            conditions.append("substr(scan_timestamp, 1, 10) >= ?")
            parameters.append(from_date)
        if to_date:
            conditions.append("substr(scan_timestamp, 1, 10) <= ?")
            parameters.append(to_date)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        try:
            connection = self._connect()
        except sqlite3.Error as exc:
            raise HistoryStoreError(f"Could not read scan history: {exc}") from exc
        try:
            rows = connection.execute(
                f"SELECT * FROM scan_history {where_clause} ORDER BY scan_timestamp DESC, id DESC",
                tuple(parameters),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]
        except sqlite3.Error as exc:
            raise HistoryStoreError(f"Could not read scan history: {exc}") from exc
        finally:
            connection.close()

    def clear(self) -> int:
        try:
            connection = self._connect()
        except sqlite3.Error as exc:
            raise HistoryStoreError(f"Could not clear scan history: {exc}") from exc
        try:
            cursor = connection.execute("DELETE FROM scan_history")
            connection.commit()
            return int(cursor.rowcount)
        except sqlite3.Error as exc:
            raise HistoryStoreError(f"Could not clear scan history: {exc}") from exc
        finally:
            connection.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> HistoryRecord:
        return HistoryRecord(
            id=int(row["id"]),
            filename=row["filename"],
            file_path=row["file_path"],
            sha256=row["sha256"],
            scan_status=row["scan_status"],
            detection_name=row["detection_name"],
            scan_source=row["scan_source"],
            scan_timestamp=row["scan_timestamp"],
            error_message=row["error_message"],
        )
