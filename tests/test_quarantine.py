"""Filesystem and SQLite tests for Stage 6 quarantine management."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from quarantine.quarantine_manager import QuarantineError, QuarantineManager
from scanner.scan import ScanRecord, ScanStatus


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "demo_signature.txt"
DEMO_SHA256 = "25a3e207163c04bfae0c060ec3d93cbb87f0fadf24c87a3b0643f5bc8171b0b8"


class QuarantineManagerTests(unittest.TestCase):
    def make_detected_record(self, source: Path) -> ScanRecord:
        return ScanRecord(
            str(source),
            ScanStatus.DETECTED,
            DEMO_SHA256,
            "SENTINEL-DEMO-TEST",
        )

    def test_detected_file_is_quarantined_with_verified_payload_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            source = root_path / "detected.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)

            record = manager.quarantine(self.make_detected_record(source))

            self.assertFalse(source.exists())
            payload = Path(record.quarantined_path)
            self.assertTrue(payload.is_file())
            self.assertEqual(manager._sha256_file(payload), DEMO_SHA256)
            self.assertEqual(record.status, "QUARANTINED")

            reopened = QuarantineManager(application_root=root_path)
            persisted = reopened.list_records()
            self.assertEqual(len(persisted), 1)
            self.assertEqual(persisted[0].original_path, str(source))
            self.assertEqual(persisted[0].sha256, DEMO_SHA256)
            self.assertEqual(persisted[0].detection_name, "SENTINEL-DEMO-TEST")

    def test_normal_and_error_records_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            manager = QuarantineManager(application_root=root_path)
            normal = ScanRecord(str(root_path / "normal.txt"), ScanStatus.NO_KNOWN_MATCH, DEMO_SHA256)
            error = ScanRecord(str(root_path / "missing.txt"), ScanStatus.ERROR, error="missing")

            with self.assertRaises(QuarantineError):
                manager.quarantine(normal)
            with self.assertRaises(QuarantineError):
                manager.quarantine(error)

    def test_source_hash_mismatch_is_rejected_without_moving(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            source = root_path / "changed.txt"
            source.write_text("harmless changed content", encoding="utf-8")
            manager = QuarantineManager(application_root=root_path)

            with self.assertRaises(QuarantineError):
                manager.quarantine(self.make_detected_record(source))

            self.assertTrue(source.exists())
            self.assertEqual(manager.list_records(), [])

    def test_restore_uses_collision_safe_alternative_and_verifies_hash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            source = root_path / "restorable.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)
            record = manager.quarantine(self.make_detected_record(source))

            source.write_text("replacement must not be overwritten", encoding="utf-8")
            restored = manager.restore(record.id)

            alternative = root_path / "restorable (1).txt"
            self.assertTrue(alternative.exists())
            self.assertEqual(manager._sha256_file(alternative), DEMO_SHA256)
            self.assertEqual(source.read_text(encoding="utf-8"), "replacement must not be overwritten")
            self.assertEqual(restored.status, "RESTORED")

    def test_payload_hash_mismatch_blocks_restore(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            source = root_path / "tamper.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)
            record = manager.quarantine(self.make_detected_record(source))

            Path(record.quarantined_path).write_text("tampered payload", encoding="utf-8")
            with self.assertRaises(QuarantineError):
                manager.restore(record.id)

            self.assertFalse(source.exists())
            self.assertIsNotNone(manager.store.get(record.id))

    def test_permanent_delete_removes_only_payload_and_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            source = root_path / "delete.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)
            record = manager.quarantine(self.make_detected_record(source))

            manager.permanently_delete(record.id)

            self.assertFalse(Path(record.quarantined_path).exists())
            self.assertIsNone(manager.store.get(record.id))
            self.assertFalse(source.exists())

    def test_pending_delete_database_cleanup_failure_preserves_pending_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-delete-failure-") as root:
            root_path = Path(root)
            source = root_path / "delete-db-failure.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)
            record = manager.quarantine(self.make_detected_record(source))

            with patch.object(manager.store, "delete", side_effect=RuntimeError("database unavailable")):
                with self.assertRaises(QuarantineError):
                    manager.permanently_delete(record.id)

            pending = manager.store.get(record.id)
            self.assertIsNotNone(pending)
            self.assertEqual(pending.status, "PENDING_DELETE")
            self.assertFalse(Path(record.quarantined_path).exists())

    def test_restart_reconciliation_removes_missing_pending_payload_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-delete-recovery-") as root:
            root_path = Path(root)
            source = root_path / "pending-recovery.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)
            record = manager.quarantine(self.make_detected_record(source))
            manager.store.update_status(record.id, "PENDING_DELETE")

            Path(record.quarantined_path).unlink()
            reopened = QuarantineManager(application_root=root_path)

            self.assertIsNone(reopened.store.get(record.id))

    def test_filesystem_delete_failure_restores_active_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-delete-fs-failure-") as root:
            root_path = Path(root)
            source = root_path / "delete-fs-failure.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)
            record = manager.quarantine(self.make_detected_record(source))

            with patch.object(Path, "unlink", side_effect=PermissionError("locked")):
                with self.assertRaises(QuarantineError):
                    manager.permanently_delete(record.id)

            active = manager.store.get(record.id)
            self.assertIsNotNone(active)
            self.assertEqual(active.status, "QUARANTINED")

    def test_metadata_rollback_restores_original_when_database_add_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-quarantine-") as root:
            root_path = Path(root)
            source = root_path / "rollback.txt"
            source.write_bytes(FIXTURE.read_bytes())
            manager = QuarantineManager(application_root=root_path)

            with patch.object(manager.store, "add", side_effect=RuntimeError("database unavailable")):
                with self.assertRaises(QuarantineError):
                    manager.quarantine(self.make_detected_record(source))

            self.assertTrue(source.exists())
            self.assertEqual(manager._sha256_file(source), DEMO_SHA256)
            self.assertEqual(manager.list_records(), [])


if __name__ == "__main__":
    unittest.main()
