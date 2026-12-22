"""Headless UI tests for Sentinel quarantine confirmations and controls."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox

from pyshield.ui.main_window import MainWindow
from scanner.scan import ScanRecord, ScanStatus


class QuarantineUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def process(self) -> None:
        self.app.processEvents()

    def test_quarantine_page_exists_and_loads_persistent_records(self) -> None:
        window = MainWindow()
        window._pages.setCurrentIndex(2)
        window._refresh_quarantine_page()
        self.assertIsNotNone(window.findChild(type(window._quarantine_table), "quarantineTable"))
        self.assertTrue(window._quarantine_refresh_button.isEnabled())
        window.close()

    def test_detected_file_scanner_result_enables_quarantine_action(self) -> None:
        window = MainWindow()
        window._pages.setCurrentIndex(1)
        record = ScanRecord(
            str(Path.cwd() / "sample.txt"),
            ScanStatus.DETECTED,
            "25a3e207163c04bfae0c060ec3d93cbb87f0fadf24c87a3b0643f5bc8171b0b8",
            "SENTINEL-DEMO-TEST",
        )
        window._handle_file_scan_complete(record)

        self.assertTrue(window._file_quarantine_button.isEnabled())
        window.close()

    def test_normal_file_scanner_result_disables_quarantine_action(self) -> None:
        window = MainWindow()
        window._pages.setCurrentIndex(1)
        record = ScanRecord(
            str(Path.cwd() / "normal.txt"),
            ScanStatus.NO_KNOWN_MATCH,
            "0" * 64,
        )
        window._handle_file_scan_complete(record)

        self.assertFalse(window._file_quarantine_button.isEnabled())
        window.close()

    def test_quarantine_confirmation_cancellation_moves_nothing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-ui-quarantine-") as root:
            source = Path(root) / "detected.txt"
            source.write_text("harmless UI cancellation test", encoding="utf-8")
            record = ScanRecord(
                str(source),
                ScanStatus.DETECTED,
                "0" * 64,
                "SENTINEL-DEMO-TEST",
            )
            window = MainWindow()

            with patch.object(
                QMessageBox,
                "question",
                return_value=QMessageBox.StandardButton.No,
            ):
                window._request_quarantine(record)

            self.assertTrue(source.exists())
            self.assertIsNone(window._quarantine_worker)
            window.close()

    def test_dashboard_quarantine_button_is_disabled_for_normal_result(self) -> None:
        window = MainWindow()
        record = ScanRecord("normal.txt", ScanStatus.NO_KNOWN_MATCH, "0" * 64)
        window._append_scan_record(record)
        window._results_table.setCurrentCell(0, 0)

        window._update_dashboard_quarantine_button()

        self.assertFalse(window._dashboard_quarantine_button.isEnabled())
        window.close()


if __name__ == "__main__":
    unittest.main()
