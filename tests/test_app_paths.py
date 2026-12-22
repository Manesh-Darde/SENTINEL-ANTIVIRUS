"""Tests for bundled resources and writable frozen-app data paths."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import app_paths


class ApplicationPathTests(unittest.TestCase):
    def test_frozen_resources_use_bundle_and_databases_use_local_app_data(self) -> None:
        with patch.object(sys, "frozen", True, create=True), patch.object(
            sys, "_MEIPASS", r"C:\bundle\_internal", create=True
        ), patch.dict("os.environ", {"LOCALAPPDATA": r"C:\Users\Tester\AppData\Local"}):
            self.assertEqual(
                app_paths.resource_path("data", "signatures.json"),
                Path(r"C:\bundle\_internal\data\signatures.json"),
            )
            self.assertEqual(
                app_paths.default_database_path("sentinel_history.db"),
                Path(r"C:\Users\Tester\AppData\Local\SENTINEL\sentinel_history.db"),
            )

    def test_source_data_paths_remain_in_project(self) -> None:
        with patch.object(sys, "frozen", False, create=True):
            project_root = Path(app_paths.__file__).resolve().parent
            self.assertEqual(app_paths.user_data_dir(), project_root)
            self.assertEqual(
                app_paths.default_database_path("sentinel_settings.db"),
                project_root / "data" / "sentinel_settings.db",
            )
            self.assertEqual(
                app_paths.resource_path("data", "signatures.json"),
                project_root / "data" / "signatures.json",
            )


if __name__ == "__main__":
    unittest.main()
