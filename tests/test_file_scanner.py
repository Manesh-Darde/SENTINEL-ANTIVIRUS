"""Headless tests for the independent SENTINEL File Scanner page."""

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QFileDialog, QLabel, QPushButton

from pyshield.ui.main_window import MainWindow
from pyshield.ui import file_scan_worker
from scanner.scan import ScanRecord, ScanStatus


FIXTURES = Path(__file__).resolve().parent / "fixtures"


class FileScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def pump_until(self, predicate, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.02)
        self.app.processEvents()
        return predicate()

    @staticmethod
    def find_label(window: MainWindow, name: str) -> QLabel:
        return window.findChild(QLabel, name)

    @staticmethod
    def find_button(window: MainWindow, name: str) -> QPushButton:
        return window.findChild(QPushButton, name)

    def wait_for_file_scan(self, window: MainWindow) -> None:
        deadline = time.monotonic() + 10
        while window._file_scan_worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.02)
        self.app.processEvents()
        self.assertIsNone(window._file_scan_worker)

    def open_file_scanner_page(self, window: MainWindow) -> None:
        window._pages.setCurrentIndex(1)

    def test_select_detected_file_displays_metadata_and_result(self) -> None:
        window = MainWindow()
        self.open_file_scanner_page(window)
        detected = FIXTURES / "demo_signature.txt"

        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(detected), "All files (*.*)")):
            window._choose_file_to_scan()

        self.assertEqual(self.find_label(window, "selectedFileNameLabel").text(), detected.name)
        self.assertIn(str(detected.resolve()), self.find_label(window, "selectedFilePathLabel").text())
        self.assertIn("bytes", self.find_label(window, "selectedFileSizeLabel").text())

        window._scan_selected_file_button.click()
        self.wait_for_file_scan(window)

        self.assertIn("DETECTED", self.find_label(window, "fileScanResultStatusLabel").text())
        self.assertIn("SENTINEL-DEMO-TEST", self.find_label(window, "fileScanDetectionLabel").text())
        self.assertEqual(len(self.find_label(window, "fileScanHashLabel").text().split(" ")[-1]), 64)
        self.assertIn("Completed", window._file_scan_progress.format())
        window.close()

    def test_normal_file_returns_no_known_match(self) -> None:
        window = MainWindow()
        window._set_selected_scan_file(FIXTURES / "normal_sample.txt")
        window._scan_selected_file_button.click()
        self.wait_for_file_scan(window)

        self.assertIn("NO_KNOWN_MATCH", self.find_label(window, "fileScanResultStatusLabel").text())
        self.assertIn("—", self.find_label(window, "fileScanDetectionLabel").text())
        self.assertEqual(len(self.find_label(window, "fileScanHashLabel").text().split(" ")[-1]), 64)
        window.close()

    def test_missing_file_returns_error(self) -> None:
        window = MainWindow()
        window._set_selected_scan_file(FIXTURES / "missing-single-file.txt")
        window._scan_selected_file_button.click()
        self.wait_for_file_scan(window)

        self.assertIn("ERROR", self.find_label(window, "fileScanResultStatusLabel").text())
        self.assertIn("Error:", self.find_label(window, "fileScanErrorLabel").text())
        window.close()

    def test_directory_selected_returns_error(self) -> None:
        window = MainWindow()
        window._set_selected_scan_file(FIXTURES)
        window._scan_selected_file_button.click()
        self.wait_for_file_scan(window)

        self.assertIn("ERROR", self.find_label(window, "fileScanResultStatusLabel").text())
        self.assertIn("regular file", self.find_label(window, "fileScanErrorLabel").text())
        window.close()

    def test_inaccessible_file_returns_error_record(self) -> None:
        window = MainWindow()
        target = FIXTURES / "normal_sample.txt"
        window._set_selected_scan_file(target)

        inaccessible = ScanRecord(
            str(target),
            ScanStatus.ERROR,
            error="Permission denied while reading file.",
        )
        with patch.object(file_scan_worker, "scan_file", return_value=inaccessible):
            window._scan_selected_file_button.click()
            self.wait_for_file_scan(window)

        self.assertIn("ERROR", self.find_label(window, "fileScanResultStatusLabel").text())
        self.assertIn("Permission denied", self.find_label(window, "fileScanErrorLabel").text())
        window.close()

    def test_repeated_scan_is_prevented_while_worker_is_running(self) -> None:
        window = MainWindow()
        target = FIXTURES / "normal_sample.txt"
        window._set_selected_scan_file(target)
        release_scan = threading.Event()

        def blocked_scan(_path):
            release_scan.wait(2)
            return ScanRecord(str(target), ScanStatus.NO_KNOWN_MATCH, "0" * 64)

        with patch.object(file_scan_worker, "scan_file", side_effect=blocked_scan):
            window._scan_selected_file_button.click()
            first_running = window._file_scan_worker.isRunning()
            window._scan_selected_file_button.click()
            self.app.processEvents()
            self.assertTrue(first_running)
            self.assertTrue(self.find_button(window, "startMonitoringButton") is not None)
            release_scan.set()
            self.wait_for_file_scan(window)

        window.close()

    def test_unexpected_worker_exception_is_reported(self) -> None:
        window = MainWindow()
        target = FIXTURES / "normal_sample.txt"
        window._set_selected_scan_file(target)

        with patch.object(file_scan_worker, "scan_file", side_effect=RuntimeError("unexpected scanner failure")):
            window._scan_selected_file_button.click()
            self.wait_for_file_scan(window)

        self.assertIn("ERROR", self.find_label(window, "fileScanResultStatusLabel").text())
        self.assertIn("unexpected scanner failure", self.find_label(window, "fileScanErrorLabel").text())
        window.close()


if __name__ == "__main__":
    unittest.main()
