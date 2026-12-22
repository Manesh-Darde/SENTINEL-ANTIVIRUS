"""Tests for persistent SENTINEL scan history."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from history.history_store import HistoryStore, HistoryStoreError
from quarantine.quarantine_manager import QuarantineManager
from scanner.scan import ScanRecord, ScanStatus


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "demo_signature.txt"
DEMO_SHA256 = "25a3e207163c04bfae0c060ec3d93cbb87f0fadf24c87a3b0643f5bc8171b0b8"


class HistoryStoreTests(unittest.TestCase):
    def make_record(self, status: ScanStatus, path: str, sha256: str = "0" * 64) -> ScanRecord:
        detection = "SENTINEL-DEMO-TEST" if status is ScanStatus.DETECTED else ""
        error = "test error" if status is ScanStatus.ERROR else ""
        return ScanRecord(path, status, sha256, detection, error)

    def test_saves_all_statuses_and_correct_sources(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-") as root:
            store = HistoryStore(Path(root) / "history.db")
            source = "FILE_SCANNER"
            for status in (ScanStatus.DETECTED, ScanStatus.NO_KNOWN_MATCH, ScanStatus.ERROR):
                sha = DEMO_SHA256 if status is ScanStatus.DETECTED else "0" * 64
                store.add(self.make_record(status, str(Path(root) / f"{status.value}.txt"), sha), source)

            records = store.list_records()
            self.assertEqual(len(records), 3)
            self.assertEqual({record.scan_status for record in records}, {
                "DETECTED", "NO_KNOWN_MATCH", "ERROR",
            })
            self.assertTrue(all(record.scan_source == source for record in records))

    def test_restart_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-") as root:
            database = Path(root) / "history.db"
            store = HistoryStore(database)
            store.add(
                self.make_record(ScanStatus.DETECTED, str(Path(root) / "persist.txt"), DEMO_SHA256),
                "CUSTOM_SCAN",
            )

            reopened = HistoryStore(database)
            records = reopened.list_records()
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].scan_source, "CUSTOM_SCAN")
            self.assertEqual(records[0].scan_status, "DETECTED")

    def test_search_status_and_date_filters(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-") as root:
            store = HistoryStore(Path(root) / "history.db")
            detected = self.make_record(ScanStatus.DETECTED, str(Path(root) / "needle-file.txt"), DEMO_SHA256)
            normal = self.make_record(ScanStatus.NO_KNOWN_MATCH, str(Path(root) / "other-file.txt"))
            store.add(detected, "QUICK_SCAN")
            store.add(normal, "REAL_TIME_MONITORING")

            searched = store.list_records(search="needle")
            self.assertEqual(len(searched), 1)
            self.assertEqual(searched[0].filename, "needle-file.txt")

            filtered = store.list_records(status="DETECTED")
            self.assertEqual(len(filtered), 1)
            self.assertEqual(filtered[0].scan_status, "DETECTED")

            today = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%d")
            dated = store.list_records(from_date=today, to_date=today)
            self.assertEqual(len(dated), 2)

    def test_duplicate_event_is_inserted_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-") as root:
            store = HistoryStore(Path(root) / "history.db")
            record = self.make_record(ScanStatus.NO_KNOWN_MATCH, str(Path(root) / "duplicate.txt"))
            first = store.add(record, "REAL_TIME_MONITORING")
            second = store.add(record, "REAL_TIME_MONITORING")

            self.assertIsNotNone(first)
            self.assertIsNone(second)
            self.assertEqual(len(store.list_records()), 1)

    def test_clear_removes_history_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-") as root:
            root_path = Path(root)
            database = root_path / "history.db"
            store = HistoryStore(database)
            store.add(self.make_record(ScanStatus.DETECTED, str(root_path / "detected.txt"), DEMO_SHA256), "FILE_SCANNER")

            source = root_path / "quarantine-source.txt"
            source.write_bytes(FIXTURE.read_bytes())
            quarantine = QuarantineManager(application_root=root_path)
            quarantine_record = quarantine.quarantine(ScanRecord(
                str(source), ScanStatus.DETECTED, DEMO_SHA256, "SENTINEL-DEMO-TEST"
            ))

            self.assertEqual(store.clear(), 1)
            self.assertEqual(store.list_records(), [])
            self.assertEqual(len(quarantine.list_records()), 1)
            self.assertTrue(Path(quarantine_record.quarantined_path).is_file())

    def test_database_error_is_returned_as_history_store_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-") as root:
            store = HistoryStore(Path(root) / "history.db")
            with patch.object(store, "_connect", side_effect=sqlite3.OperationalError("database unavailable")):
                with self.assertRaises(HistoryStoreError):
                    store.add(
                        self.make_record(ScanStatus.ERROR, str(Path(root) / "error.txt"), ""),
                        "FILE_SCANNER",
                    )


if __name__ == "__main__":
    unittest.main()
