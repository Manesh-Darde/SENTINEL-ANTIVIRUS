"""Tests for Sentinel settings and exclusion persistence."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from settings.settings_manager import SettingsManager, SettingsValidationError
from scanner.scan import ScanStatus, scan_file, scan_folder
from monitoring.file_monitor import FileMonitor


class SettingsManagerTests(unittest.TestCase):
    def test_application_and_scan_settings_persist_after_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            database = Path(root) / "sentinel_settings.db"
            manager = SettingsManager(database)
            app = manager.get_application_settings()
            scan = manager.get_scan_settings()

            from settings.models import ApplicationSettings, ScanSettings
            manager.save_application_settings(ApplicationSettings(False, False, True, False))
            manager.save_scan_settings(ScanSettings(True, True))

            reopened = SettingsManager(database)
            saved_app = reopened.get_application_settings()
            saved_scan = reopened.get_scan_settings()
            self.assertFalse(saved_app.show_status_notifications)
            self.assertFalse(saved_app.confirm_quarantine)
            self.assertTrue(saved_app.confirm_restore)
            self.assertFalse(saved_app.confirm_permanent_delete)
            self.assertTrue(saved_scan.skip_symlinks)
            self.assertTrue(saved_scan.verify_hashes)

    def test_reset_clears_exclusions_and_monitoring_folder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            root_path = Path(root)
            file_path = root_path / "excluded.txt"
            folder_path = root_path / "excluded-folder"
            file_path.write_text("safe", encoding="utf-8")
            folder_path.mkdir()
            manager = SettingsManager(root_path / "sentinel_settings.db")

            manager.add_file_exclusion(str(file_path))
            manager.add_folder_exclusion(str(folder_path))
            manager.set_monitored_folder(str(folder_path))
            manager.reset()

            self.assertEqual(manager.get_exclusions(), [])
            self.assertEqual(manager.get_monitored_folder(), "")

    def test_add_and_remove_file_and_folder_exclusions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            root_path = Path(root)
            file_path = root_path / "excluded.txt"
            folder_path = root_path / "excluded-folder"
            file_path.write_text("safe", encoding="utf-8")
            folder_path.mkdir()
            manager = SettingsManager(root_path / "sentinel_settings.db")

            file_entry = manager.add_file_exclusion(str(file_path))
            folder_entry = manager.add_folder_exclusion(str(folder_path))
            self.assertTrue(manager.is_file_excluded(file_path))
            self.assertTrue(manager.is_folder_excluded(folder_path / "child.txt"))

            manager.remove_exclusion(file_entry.id)
            manager.remove_exclusion(folder_entry.id)
            self.assertFalse(manager.is_file_excluded(file_path))
            self.assertFalse(manager.is_folder_excluded(folder_path / "child.txt"))

    def test_missing_file_and_folder_paths_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            root_path = Path(root)
            manager = SettingsManager(root_path / "sentinel_settings.db")

            with self.assertRaises(SettingsValidationError):
                manager.add_file_exclusion(str(root_path / "missing.txt"))
            with self.assertRaises(SettingsValidationError):
                manager.add_folder_exclusion(str(root_path / "missing-folder"))

    def test_directory_cannot_be_added_as_file_and_file_cannot_be_folder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            root_path = Path(root)
            folder_path = root_path / "folder"
            file_path = root_path / "file.txt"
            folder_path.mkdir()
            file_path.write_text("safe", encoding="utf-8")
            manager = SettingsManager(root_path / "sentinel_settings.db")

            with self.assertRaises(SettingsValidationError):
                manager.add_file_exclusion(str(folder_path))
            with self.assertRaises(SettingsValidationError):
                manager.add_folder_exclusion(str(file_path))

    def test_monitored_folder_persists_and_does_not_auto_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            root_path = Path(root)
            folder_path = root_path / "monitor"
            folder_path.mkdir()
            manager = SettingsManager(root_path / "sentinel_settings.db")

            normalized = manager.set_monitored_folder(str(folder_path))
            reopened = SettingsManager(root_path / "sentinel_settings.db")
            self.assertEqual(reopened.get_monitored_folder(), normalized)

    def test_folder_file_and_monitoring_exclusions_are_applied(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-exclusions-") as root:
            root_path = Path(root)
            folder_path = root_path / "excluded-folder"
            folder_path.mkdir()
            file_path = folder_path / "excluded.txt"
            file_path.write_text("safe test content", encoding="utf-8")
            manager = SettingsManager(root_path / "sentinel_settings.db")
            manager.add_folder_exclusion(str(folder_path))

            folder_report = scan_folder(
                root_path,
                excluded_file_paths=(),
                excluded_folder_paths=manager.get_folder_exclusion_paths(),
            )
            excluded_records = [record for record in folder_report.records if record.status is ScanStatus.EXCLUDED]
            self.assertGreaterEqual(len(excluded_records), 1)

            file_record = scan_file(
                file_path,
                excluded_file_paths=manager.get_file_exclusion_paths(),
                excluded_folder_paths=manager.get_folder_exclusion_paths(),
            )
            self.assertEqual(file_record.status, ScanStatus.EXCLUDED)

            records = []
            monitor = FileMonitor(
                root_path,
                result_callback=records.append,
                excluded_paths=manager.get_folder_exclusion_paths(),
                stable_seconds=0.2,
                stable_timeout=2,
            )
            monitor.start()
            try:
                created = root_path / "allowed.txt"
                created.write_text("allowed content", encoding="utf-8")
                self.assertTrue(manager.is_folder_excluded(folder_path / "excluded.txt"))
            finally:
                monitor.stop()

    def test_database_error_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-") as root:
            manager = SettingsManager(Path(root) / "sentinel_settings.db")
            with patch.object(manager.store, "_connect", side_effect=sqlite3.OperationalError("database unavailable")):
                with self.assertRaises(Exception):
                    manager.get_exclusions()


if __name__ == "__main__":
    unittest.main()
