"""Headless UI tests for the SENTINEL Scan History page."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox

from history.history_store import HistoryStore
from pyshield.ui.main_window import MainWindow
from scanner.scan import ScanRecord, ScanStatus


class ScanHistoryUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_history_page_and_refresh_are_available(self) -> None:
        window = MainWindow()
        window._pages.setCurrentIndex(3)
        window._refresh_scan_history_page()
        self.assertTrue(window._history_refresh_button.isEnabled())
        self.assertTrue(window._history_clear_button.isEnabled())
        window.close()

    def test_clear_history_cancellation_preserves_records(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-ui-") as root:
            store = HistoryStore(Path(root) / "history.db")
            store.add(
                ScanRecord(str(Path(root) / "cancel.txt"), ScanStatus.NO_KNOWN_MATCH, "0" * 64),
                "FILE_SCANNER",
            )
            window = MainWindow()
            window._history_store = store

            with patch.object(
                QMessageBox,
                "warning",
                return_value=QMessageBox.StandardButton.No,
            ):
                window._clear_scan_history()

            self.assertEqual(len(store.list_records()), 1)
            window.close()

    def test_history_page_displays_saved_status_and_details(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-history-ui-") as root:
            store = HistoryStore(Path(root) / "history.db")
            record = store.add(
                ScanRecord(
                    str(Path(root) / "detected.txt"),
                    ScanStatus.DETECTED,
                    "25a3e207163c04bfae0c060ec3d93cbb87f0fadf24c87a3b0643f5bc8171b0b8",
                    "SENTINEL-DEMO-TEST",
                ),
                "CUSTOM_SCAN",
            )
            self.assertIsNotNone(record)

            window = MainWindow()
            window._history_store = store
            window._refresh_scan_history_page()

            self.assertGreaterEqual(window._history_table.rowCount(), 1)
            self.assertIn("DETECTED", window._history_table.item(0, 2).text())
            self.assertIn("CUSTOM_SCAN", window._history_table.item(0, 3).text())
            window.close()


if __name__ == "__main__":
    unittest.main()
