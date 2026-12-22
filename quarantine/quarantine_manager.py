"""Safe filesystem and SQLite operations for quarantined files."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app_paths import user_data_dir
from scanner.scan import ScanRecord, ScanStatus

from .models import QuarantineRecord
from .quarantine_store import QuarantineStore


_CHUNK_SIZE = 1024 * 1024


class QuarantineError(Exception):
    """A quarantine operation could not be completed safely."""


class QuarantineManager:
    """Move, restore, and delete quarantined files with hash verification."""

    def __init__(
        self,
        application_root: Path | str | None = None,
        quarantine_dir: Path | str | None = None,
    ) -> None:
        root = Path(application_root).resolve() if application_root else user_data_dir()
        self.root = root
        self.quarantine_dir = (Path(quarantine_dir).resolve() if quarantine_dir else root / "quarantine").resolve()
        self.payload_dir = (self.quarantine_dir / "payloads").resolve()
        self.payload_dir.mkdir(parents=True, exist_ok=True)
        self.store = QuarantineStore(self.quarantine_dir / "quarantine.sqlite3")
        self.reconcile_pending_deletes()

    def list_records(self) -> list[QuarantineRecord]:
        return self.store.list_records()

    def quarantine(self, record: ScanRecord) -> QuarantineRecord:
        if record.status is not ScanStatus.DETECTED:
            raise QuarantineError("Only DETECTED files may be quarantined.")
        if not record.sha256 or len(record.sha256) != 64:
            raise QuarantineError("The detected file has no valid SHA-256 value.")
        if not record.detection_name.strip():
            raise QuarantineError("The detected file has no detection name.")

        source = Path(record.path).expanduser().absolute()
        if not self._safe_source_path(source):
            raise QuarantineError("Unsafe or linked source path.")
        if not source.is_file():
            raise QuarantineError("The source file no longer exists or is not a regular file.")

        source_hash = self._sha256_file(source)
        if source_hash != record.sha256.lower():
            raise QuarantineError("Source hash changed after scanning. Quarantine was cancelled.")

        record_id = str(uuid.uuid4())
        final_name = record_id
        temp_path = self.payload_dir / f".{record_id}.tmp"
        final_path = self.payload_dir / final_name

        try:
            shutil.copy2(source, temp_path)
            copied_hash = self._sha256_file(temp_path)
            if copied_hash != record.sha256.lower():
                temp_path.unlink(missing_ok=True)
                raise QuarantineError("Quarantined payload hash mismatch. Original was preserved.")

            # Verify once more immediately before removing the original.
            source_hash = self._sha256_file(source)
            if source_hash != record.sha256.lower():
                temp_path.unlink(missing_ok=True)
                raise QuarantineError("Source changed during quarantine. Original was preserved.")

            os.replace(temp_path, final_path)
            try:
                source.unlink()
            except OSError:
                final_path.unlink(missing_ok=True)
                raise QuarantineError("Could not remove the original after verified copy. No quarantine record was added.")

            if not source.exists() and self._sha256_file(final_path) == record.sha256.lower():
                quarantine_record = QuarantineRecord(
                    id=record_id,
                    original_path=str(source),
                    original_filename=source.name,
                    quarantined_path=str(final_path),
                    sha256=record.sha256.lower(),
                    detection_name=record.detection_name,
                    quarantined_at=datetime.now(timezone.utc).isoformat(),
                    status="QUARANTINED",
                )
                try:
                    self.store.add(quarantine_record)
                    return quarantine_record
                except Exception as exc:
                    # Metadata failure: restore the original and remove the verified payload copy.
                    try:
                        shutil.copy2(final_path, source)
                        if self._sha256_file(source) != record.sha256.lower():
                            raise OSError("restored source hash mismatch")
                        final_path.unlink(missing_ok=True)
                    except Exception as rollback_exc:
                        raise QuarantineError(
                            f"Quarantine metadata failed and rollback also failed: {exc}; rollback: {rollback_exc}; payload: {final_path}"
                        ) from exc
                    raise QuarantineError(f"Quarantine metadata failed; original was restored: {exc}") from exc
        except QuarantineError:
            temp_path.unlink(missing_ok=True)
            raise
        except OSError as exc:
            temp_path.unlink(missing_ok=True)
            raise QuarantineError(f"Could not safely quarantine the file: {exc}") from exc

    def restore(self, record_id: str) -> QuarantineRecord:
        record = self.store.get(record_id)
        if record is None:
            raise QuarantineError("Quarantine record was not found.")
        if record.status != "QUARANTINED":
            raise QuarantineError("Only active quarantined records may be restored.")

        payload = Path(record.quarantined_path).resolve()
        if not self._safe_payload_path(payload):
            raise QuarantineError("Unsafe quarantined payload path.")
        if payload.is_symlink() or not payload.is_file():
            raise QuarantineError("Quarantined payload is missing or is not a regular file.")
        if self._sha256_file(payload) != record.sha256.lower():
            raise QuarantineError("Quarantined payload hash mismatch. Restore cancelled.")

        destination = self._validated_original_destination(record.original_path)
        destination = self._collision_safe_destination(destination)

        destination.parent.mkdir(parents=True, exist_ok=True)
        temp_path: Path | None = None
        try:
            descriptor, temp_name = tempfile.mkstemp(
                prefix=".sentinel-restore-",
                dir=str(destination.parent),
            )
            os.close(descriptor)
            temp_path = Path(temp_name)
            shutil.copy2(payload, temp_path)
            temp_hash = self._sha256_file(temp_path)
            if temp_hash != record.sha256.lower():
                temp_path.unlink(missing_ok=True)
                raise QuarantineError("Restored copy hash mismatch. Quarantined payload was preserved.")

            if destination.exists() or destination.is_symlink():
                temp_path.unlink(missing_ok=True)
                destination = self._collision_safe_destination(destination)
                descriptor, temp_name = tempfile.mkstemp(
                    prefix=".sentinel-restore-",
                    dir=str(destination.parent),
                )
                os.close(descriptor)
                temp_path = Path(temp_name)
                shutil.copy2(payload, temp_path)
                if self._sha256_file(temp_path) != record.sha256.lower():
                    temp_path.unlink(missing_ok=True)
                    raise QuarantineError("Restored copy hash mismatch. Quarantined payload was preserved.")

            os.replace(temp_path, destination)
            if self._sha256_file(destination) != record.sha256.lower():
                destination.unlink(missing_ok=True)
                raise QuarantineError("Post-restore hash mismatch. Quarantined payload was preserved.")

            try:
                payload.unlink()
            except OSError:
                payload_cleanup_failed = True
            else:
                payload_cleanup_failed = False

            try:
                self.store.update_status(record_id, "RESTORED")
            except Exception as exc:
                # Best-effort rollback: remove restored copy and preserve payload.
                try:
                    if not payload_cleanup_failed:
                        shutil.copy2(destination, payload)
                    destination.unlink(missing_ok=True)
                except Exception:
                    pass
                raise QuarantineError(f"Could not update restore metadata: {exc}") from exc

            return QuarantineRecord(
                id=record.id,
                original_path=str(destination),
                original_filename=record.original_filename,
                quarantined_path=record.quarantined_path,
                sha256=record.sha256,
                detection_name=record.detection_name,
                quarantined_at=record.quarantined_at,
                status="RESTORED",
            )
        except QuarantineError:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            raise
        except OSError as exc:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            raise QuarantineError(f"Could not safely restore the file: {exc}") from exc

    def reconcile_pending_deletes(self) -> None:
        """Remove stale PENDING_DELETE records whose payload is already absent."""
        for record in self.store.list_records("PENDING_DELETE"):
            payload = Path(record.quarantined_path)
            if not payload.exists() or payload.is_symlink():
                try:
                    self.store.delete(record.id)
                except Exception:
                    continue

    def permanently_delete(self, record_id: str) -> None:
        record = self.store.get(record_id)
        if record is None:
            raise QuarantineError("Quarantine record was not found.")
        if record.status != "QUARANTINED":
            raise QuarantineError("Only active quarantined records may be permanently deleted.")

        payload = Path(record.quarantined_path).resolve()
        if not self._safe_payload_path(payload):
            raise QuarantineError("Unsafe quarantined payload path.")
        if payload.is_symlink():
            raise QuarantineError("Quarantined payload is a symbolic link.")
        if payload.exists() and not payload.is_file():
            raise QuarantineError("Quarantined payload is not a regular file.")

        if not payload.exists():
            raise QuarantineError("Quarantined payload is missing; metadata was preserved.")

        try:
            self.store.update_status(record_id, "PENDING_DELETE")
        except Exception as exc:
            raise QuarantineError(f"Could not prepare permanent deletion: {exc}") from exc

        try:
            payload.unlink()
        except OSError as exc:
            try:
                self.store.update_status(record_id, "QUARANTINED")
            except Exception:
                pass
            raise QuarantineError(f"Could not delete quarantined payload; record restored to QUARANTINED: {exc}") from exc

        try:
            self.store.delete(record_id)
        except Exception as exc:
            raise QuarantineError(
                f"Payload was deleted, but cleanup metadata failed and PENDING_DELETE was retained: {exc}"
            ) from exc

    def _safe_source_path(self, source: Path) -> bool:
        if not source.is_absolute():
            return False
        if "\x00" in str(source):
            return False
        if source.is_symlink():
            return False
        if self._is_path_within(source, self.quarantine_dir):
            return False
        return not self._has_linked_component(source)

    def _safe_payload_path(self, payload: Path) -> bool:
        if not payload.is_absolute():
            return False
        if "\x00" in str(payload):
            return False
        if not self._is_path_within(payload, self.payload_dir):
            return False
        return not self._has_linked_component(payload)

    def _validated_original_destination(self, original_path: str) -> Path:
        original = Path(original_path).expanduser()
        if not original.is_absolute():
            raise QuarantineError("Invalid relative original path.")
        if ".." in original.parts:
            raise QuarantineError("Refusing to restore a traversal original path.")
        destination = original.absolute()
        if not destination.is_absolute() or "\x00" in str(destination):
            raise QuarantineError("Invalid original path.")
        if self._is_path_within(destination, self.quarantine_dir):
            raise QuarantineError("Refusing to restore inside the quarantine directory.")
        if self._has_linked_component(destination.parent):
            raise QuarantineError("Refusing to restore through a symbolic link or junction.")
        if destination.is_symlink():
            raise QuarantineError("Refusing to overwrite a symbolic link.")
        return destination

    @staticmethod
    def _has_linked_component(path: Path) -> bool:
        current = path
        while True:
            is_junction = getattr(current, "is_junction", None)
            if current.is_symlink() or (callable(is_junction) and bool(is_junction())):
                return True
            if current.parent == current:
                return False
            current = current.parent

    @staticmethod
    def _is_path_within(path: Path, parent: Path) -> bool:
        try:
            path.relative_to(parent)
            return True
        except ValueError:
            return False

    def _collision_safe_destination(self, destination: Path) -> Path:
        if not destination.exists() and not destination.is_symlink():
            return destination
        suffix = destination.suffix
        stem = destination.stem
        parent = destination.parent
        counter = 1
        while True:
            candidate = parent / f"{stem} ({counter}){suffix}"
            if not candidate.exists() and not candidate.is_symlink():
                return candidate
            counter += 1

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK_SIZE):
                digest.update(chunk)
        return digest.hexdigest()
