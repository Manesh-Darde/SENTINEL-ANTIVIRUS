"""Tests for the local SHA-256 scanner, using harmless text fixtures."""

import unittest
from pathlib import Path

from scanner.scan import ScanStatus, scan_file, scan_folder


FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAMPLES = Path(__file__).resolve().parents[1] / "samples"
DEMO_FILE = FIXTURES / "demo_signature.txt"
NORMAL_FILE = FIXTURES / "normal_sample.txt"
DETECTED_SAMPLE = SAMPLES / "test_detected.txt"
NORMAL_SAMPLE = SAMPLES / "test_normal.txt"


class ScannerTests(unittest.TestCase):
    def test_demo_fixture_matches_named_signature(self) -> None:
        result = scan_file(DEMO_FILE)
        self.assertEqual(result.status, ScanStatus.DETECTED)
        self.assertEqual(result.detection_name, "SENTINEL-DEMO-TEST")
        self.assertEqual(len(result.sha256), 64)

    def test_normal_fixture_has_no_known_match(self) -> None:
        result = scan_file(NORMAL_FILE)
        self.assertEqual(result.status, ScanStatus.NO_KNOWN_MATCH)
        self.assertEqual(result.detection_name, "")
        self.assertEqual(len(result.sha256), 64)

    def test_edited_detected_sample_matches_manual_signature(self) -> None:
        result = scan_file(DETECTED_SAMPLE)
        self.assertEqual(result.status, ScanStatus.DETECTED)
        self.assertEqual(result.detection_name, "SENTINEL-MANUAL-TEST")

    def test_edited_normal_sample_has_no_known_match(self) -> None:
        result = scan_file(NORMAL_SAMPLE)
        self.assertEqual(result.status, ScanStatus.NO_KNOWN_MATCH)
        self.assertEqual(result.detection_name, "")

    def test_folder_report_counts_files_and_detections(self) -> None:
        report = scan_folder(FIXTURES)
        self.assertEqual(report.files_scanned, 2)
        self.assertEqual(report.threats_detected, 1)
        self.assertEqual(report.errors, 0)
        self.assertGreaterEqual(report.duration_seconds, 0)

    def test_missing_file_returns_error(self) -> None:
        result = scan_file(FIXTURES / "does-not-exist.txt")
        self.assertEqual(result.status, ScanStatus.ERROR)
        self.assertTrue(result.error)

    def test_invalid_folder_returns_error_record(self) -> None:
        report = scan_folder(FIXTURES / "not-a-folder")
        self.assertEqual(report.files_scanned, 0)
        self.assertEqual(report.errors, 1)


if __name__ == "__main__":
    unittest.main()
