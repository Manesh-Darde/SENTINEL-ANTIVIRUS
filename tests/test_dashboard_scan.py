"""Headless integration test for dashboard scanning via its QThread worker."""

import os
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QFileDialog, QPushButton
from PySide6.QtCore import QStandardPaths

from pyshield.ui.main_window import MainWindow


FIXTURES = Path(__file__).resolve().parent / "fixtures"


class DashboardScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def wait_for_scan(self, window: MainWindow) -> None:
        deadline = time.monotonic() + 10
        while window._scan_worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.app.processEvents()
        self.assertIsNone(window._scan_worker, "background scan did not finish in time")

    def test_dashboard_scan_updates_actual_counts_and_results(self) -> None:
        window = MainWindow()
        window._start_scan(str(FIXTURES))
        self.wait_for_scan(window)
        self.assertEqual(window._files_scanned_value.text(), "2")
        self.assertEqual(window._threats_detected_value.text(), "1")
        self.assertEqual(window._scan_errors_value.text(), "0")
        self.assertEqual(window._results_table.rowCount(), 2)
        displayed_results = [
            window._results_table.item(row, 1).text()
            for row in range(window._results_table.rowCount())
        ]
        self.assertTrue(any("SENTINEL-DEMO-TEST" in result for result in displayed_results))
        self.assertIn("Scan completed", window._activity_summary_label.text())
        self.assertIn("2 files scanned", window._scan_progress_label.text())
        window.close()

    def test_new_scan_refreshes_counters_and_recent_activity(self) -> None:
        window = MainWindow()
        window._start_scan(str(FIXTURES))
        self.wait_for_scan(window)

        missing_folder = FIXTURES / "missing-directory"
        window._start_scan(str(missing_folder))
        self.wait_for_scan(window)

        self.assertEqual(window._files_scanned_value.text(), "0")
        self.assertEqual(window._threats_detected_value.text(), "0")
        self.assertEqual(window._scan_errors_value.text(), "1")
        self.assertEqual(window._results_table.rowCount(), 1)
        self.assertIn("ERROR", window._results_table.item(0, 1).text())
        self.assertIn("1 errors", window._activity_summary_label.text())
        self.assertIn("Scan completed", window._scan_progress_label.text())
        window.close()

    def test_quick_and_custom_buttons_start_selected_folder_scans(self) -> None:
        window = MainWindow()
        buttons = {button.text(): button for button in window.findChildren(QPushButton)}

        with patch.object(QStandardPaths, "writableLocation", return_value=str(FIXTURES)):
            buttons["▶   Quick scan"].click()
        self.wait_for_scan(window)
        self.assertEqual(window._files_scanned_value.text(), "2")
        self.assertEqual(window._threats_detected_value.text(), "1")
        self.assertEqual(window._scan_errors_value.text(), "0")

        with patch.object(QFileDialog, "getExistingDirectory", return_value=str(FIXTURES)):
            buttons["＋   Custom scan"].click()
        self.wait_for_scan(window)
        self.assertEqual(window._files_scanned_value.text(), "2")
        self.assertEqual(window._threats_detected_value.text(), "1")
        self.assertEqual(window._scan_errors_value.text(), "0")
        self.assertIn("SENTINEL-DEMO-TEST", window._activity_summary_label.text() + " ".join(
            window._results_table.item(row, 1).text()
            for row in range(window._results_table.rowCount())
        ))
        window.close()


if __name__ == "__main__":
    unittest.main()
