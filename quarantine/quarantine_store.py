"""SQLite persistence for Sentinel quarantine metadata."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import QuarantineRecord


class QuarantineStore:
    """Small SQLite repository for quarantine records."""

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        return connection

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantine_records (
                    id TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    quarantined_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    detection_name TEXT NOT NULL,
                    quarantined_at TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('QUARANTINED', 'RESTORED', 'PENDING_DELETE'))
                )
                """
            )
            connection.commit()
        finally:
            connection.close()

    def add(self, record: QuarantineRecord) -> None:
        connection = self._connect()
        try:
            connection.execute(
                """
                INSERT INTO quarantine_records
                    (id, original_path, original_filename, quarantined_path,
                     sha256, detection_name, quarantined_at, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.original_path,
                    record.original_filename,
                    record.quarantined_path,
                    record.sha256,
                    record.detection_name,
                    record.quarantined_at,
                    record.status,
                ),
            )
            connection.commit()
        finally:
            connection.close()

    def list_records(self, status: str | None = None) -> list[QuarantineRecord]:
        connection = self._connect()
        try:
            if status is None:
                rows = connection.execute(
                    "SELECT * FROM quarantine_records ORDER BY quarantined_at DESC"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM quarantine_records WHERE status = ? ORDER BY quarantined_at DESC",
                    (status,),
                ).fetchall()
            return [self._row_to_record(row) for row in rows]
        finally:
            connection.close()

    def get(self, record_id: str) -> QuarantineRecord | None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT * FROM quarantine_records WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None
        finally:
            connection.close()

    def update_status(self, record_id: str, status: str) -> None:
        connection = self._connect()
        try:
            connection.execute(
                "UPDATE quarantine_records SET status = ? WHERE id = ?",
                (status, record_id),
            )
            connection.commit()
        finally:
            connection.close()

    def delete(self, record_id: str) -> None:
        connection = self._connect()
        try:
            connection.execute(
                "DELETE FROM quarantine_records WHERE id = ?",
                (record_id,),
            )
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> QuarantineRecord:
        return QuarantineRecord(
            id=row["id"],
            original_path=row["original_path"],
            original_filename=row["original_filename"],
            quarantined_path=row["quarantined_path"],
            sha256=row["sha256"],
            detection_name=row["detection_name"],
            quarantined_at=row["quarantined_at"],
            status=row["status"],
        )
