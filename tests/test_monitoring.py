"""End-to-end tests for Sentinel's real-time monitor and dashboard signals."""

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from collections.abc import Callable
from typing import cast

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QFileDialog, QLabel, QPushButton

from monitoring.file_monitor import FileMonitor
from pyshield.ui.monitor_worker import MonitorWorker
from pyshield.ui.main_window import MainWindow
from scanner.scan import ScanRecord


FIXTURE_DETECTED = Path(__file__).resolve().parent / "fixtures" / "demo_signature.txt"


class MonitoringDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def pump_until(self, predicate: Callable[[], bool], timeout: float = 12.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.02)
        self.app.processEvents()
        return predicate()

    def test_detect_modify_live_stats_and_stop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-monitor-") as temporary_folder:
            monitored_folder = Path(temporary_folder)
            window = MainWindow()

            def counter(name: str) -> QLabel:
                return cast(QLabel, window.findChild(QLabel, name))

            files_scanned = counter("filesScannedValue")
            threats_detected = counter("threatsDetectedValue")
            scan_errors = counter("scanErrorsValue")
            status_pill = counter("statusPill")
            summary = counter("activitySummaryLabel")
            start_button = cast(QPushButton, window.findChild(QPushButton, "startMonitoringButton"))
            stop_button = cast(QPushButton, window.findChild(QPushButton, "stopMonitoringButton"))

            with patch.object(QFileDialog, "getExistingDirectory", return_value=str(monitored_folder)):
                start_button.click()

            self.assertTrue(self.pump_until(lambda: status_pill.text().endswith("MONITORING ON")))
            self.assertIn("MONITORING ON", status_pill.text())

            detected_file = monitored_folder / "detected-copy.txt"
            detected_file.write_bytes(FIXTURE_DETECTED.read_bytes())
            self.assertTrue(self.pump_until(lambda: int(files_scanned.text()) >= 1))
            self.assertEqual(threats_detected.text(), "1")
            time.sleep(1.2)

            self.assertIn("SENTINEL-DEMO-TEST", summary.text())

            stop_button.click()
            self.assertTrue(self.pump_until(lambda: status_pill.text().endswith("MONITORING OFF")))
            self.assertIn("MONITORING OFF", status_pill.text())
            counts_after_stop = (files_scanned.text(), threats_detected.text(), scan_errors.text())

            (monitored_folder / "created-after-stop.txt").write_bytes(FIXTURE_DETECTED.read_bytes())
            time.sleep(1.0)
            self.app.processEvents()
            self.assertEqual(
                counts_after_stop,
                (files_scanned.text(), threats_detected.text(), scan_errors.text()),
            )
            window.close()

    def test_monitor_worker_stop_and_wait_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-worker-stop-") as temporary_folder:
            worker = MonitorWorker(Path(temporary_folder))
            worker.start()
            self.assertTrue(self.pump_until(lambda: worker.has_started_monitor))
            worker.request_stop()
            worker.request_stop()
            self.assertTrue(worker.wait_until_stopped(10.0))
            worker.wait(5000)
            self.assertFalse(worker.isRunning())

    def test_monitor_does_not_start_without_user_selected_folder(self) -> None:
        window = MainWindow()
        with patch.object(QFileDialog, "getExistingDirectory", return_value=""):
            cast(QPushButton, window.findChild(QPushButton, "startMonitoringButton")).click()
        status_pill = cast(QLabel, window.findChild(QLabel, "statusPill"))
        self.assertIn("MONITORING OFF", status_pill.text())
        window.close()

    def test_partial_write_is_scanned_only_after_stability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-stability-") as temporary_folder:
            monitored_folder = Path(temporary_folder)
            records: list[ScanRecord] = []
            monitor = FileMonitor(
                monitored_folder,
                result_callback=records.append,
                stable_seconds=0.3,
                stable_timeout=5.0,
            )
            monitor.start()
            target = monitored_folder / "partial.txt"
            try:
                target.write_text("partial", encoding="utf-8")
                time.sleep(0.15)
                target.write_bytes(FIXTURE_DETECTED.read_bytes())
                deadline = time.monotonic() + 8
                while not records and time.monotonic() < deadline:
                    time.sleep(0.05)
                time.sleep(0.8)

                self.assertEqual(len(records), 1)
                self.assertEqual(records[0].detection_name, "SENTINEL-DEMO-TEST")
                self.assertEqual(records[0].sha256, "25a3e207163c04bfae0c060ec3d93cbb87f0fadf24c87a3b0643f5bc8171b0b8")
            finally:
                monitor.stop()

    def test_duplicate_modified_events_create_one_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-dedup-") as temporary_folder:
            monitored_folder = Path(temporary_folder)
            records: list[ScanRecord] = []
            monitor = FileMonitor(
                monitored_folder,
                result_callback=records.append,
                stable_seconds=0.3,
                stable_timeout=5.0,
            )
            monitor.start()
            target = monitored_folder / "dedup.txt"
            try:
                target.write_text("unchanged harmless content", encoding="utf-8")
                deadline = time.monotonic() + 8
                while not records and time.monotonic() < deadline:
                    time.sleep(0.05)
                time.sleep(1.2)
                self.assertEqual(len(records), 1)
            finally:
                monitor.stop()

    def test_directory_events_are_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-directory-") as temporary_folder:
            monitored_folder = Path(temporary_folder)
            records: list[ScanRecord] = []
            monitor = FileMonitor(monitored_folder, result_callback=records.append)
            monitor.start()
            try:
                (monitored_folder / "nested-directory").mkdir()
                time.sleep(1.5)
                self.assertEqual(records, [])
            finally:
                monitor.stop()

    def test_permission_error_during_stability_is_returned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-access-") as temporary_folder:
            monitored_folder = Path(temporary_folder)
            target = monitored_folder / "protected.txt"
            target.write_text("safe test content", encoding="utf-8")
            monitor = FileMonitor(
                monitored_folder,
                result_callback=lambda record: None,
                stable_seconds=0.1,
                stable_timeout=0.4,
            )
            wait_until_stable = cast(
                Callable[[Path], tuple[bool, str]],
                getattr(monitor, "_wait_until_stable"),
            )
            with patch.object(Path, "stat", side_effect=PermissionError("access denied")):
                stable, error = wait_until_stable(target)
            self.assertFalse(stable)
            self.assertIn("access denied", error)

    def test_monitor_can_stop_and_restart_with_new_observer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-restart-") as temporary_folder:
            monitored_folder = Path(temporary_folder)
            window = MainWindow()
            status_pill = cast(QLabel, window.findChild(QLabel, "statusPill"))
            files_scanned = cast(QLabel, window.findChild(QLabel, "filesScannedValue"))
            start_button = cast(QPushButton, window.findChild(QPushButton, "startMonitoringButton"))
            stop_button = cast(QPushButton, window.findChild(QPushButton, "stopMonitoringButton"))

            with patch.object(QFileDialog, "getExistingDirectory", return_value=str(monitored_folder)):
                start_button.click()
            self.assertTrue(self.pump_until(lambda: status_pill.text().endswith("MONITORING ON")))

            stop_button.click()
            self.assertTrue(self.pump_until(lambda: status_pill.text().endswith("MONITORING OFF")))
            self.assertTrue(self.pump_until(lambda: start_button.isEnabled()))

            with patch.object(QFileDialog, "getExistingDirectory", return_value=str(monitored_folder)):
                start_button.click()
            self.assertTrue(self.pump_until(lambda: status_pill.text().endswith("MONITORING ON")))

            (monitored_folder / "after-restart.txt").write_text("ordinary restart test", encoding="utf-8")
            self.assertTrue(self.pump_until(lambda: int(files_scanned.text()) >= 1))

            stop_button.click()
            self.assertTrue(self.pump_until(lambda: status_pill.text().endswith("MONITORING OFF")))
            self.assertTrue(self.pump_until(lambda: start_button.isEnabled()))
            window.close()


if __name__ == "__main__":
    unittest.main()
