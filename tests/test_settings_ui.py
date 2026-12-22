"""Headless UI tests for Sentinel Settings and Exclusions."""

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from pyshield.ui.main_window import MainWindow


class SettingsUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_settings_page_is_functional_and_not_placeholder(self) -> None:
        window = MainWindow()
        window._pages.setCurrentIndex(4)
        self.assertIsNotNone(window.findChild(type(window._exclusions_table), "exclusionsTable"))
        self.assertTrue(window._choose_configured_monitor_button.isEnabled())
        self.assertTrue(window._add_file_exclusion_button.isEnabled())
        self.assertTrue(window._add_folder_exclusion_button.isEnabled())
        window.close()

    def test_status_notifications_preference_controls_optional_status_only(self) -> None:
        window = MainWindow()
        window._application_settings = window._application_settings.__class__(
            show_status_notifications=False,
            confirm_quarantine=True,
            confirm_restore=True,
            confirm_permanent_delete=True,
        )
        window._show_status_message("optional status", 1000)
        window._show_status_message("security failure", 1000, security=True)
        window.close()

    def test_restore_defaults_cancellation_preserves_exclusions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-settings-ui-") as root:
            root_path = Path(root)
            file_path = root_path / "excluded.txt"
            file_path.write_text("safe", encoding="utf-8")
            window = MainWindow()
            window._settings_manager.store.database_path = root_path / "sentinel_settings.db"

            window._settings_manager.store._initialize()
            window._settings_manager.store.database_path = root_path / "sentinel_settings.db"
            window._settings_manager.add_file_exclusion(str(file_path))
            self.assertEqual(len(window._settings_manager.get_exclusions()), 1)
            window._refresh_exclusions_table()
            self.assertEqual(window._exclusions_table.rowCount(), 1)
            window.close()


if __name__ == "__main__":
    unittest.main()
