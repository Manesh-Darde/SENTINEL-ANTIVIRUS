"""Background worker for explicit quarantine operations."""

from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from quarantine.quarantine_manager import QuarantineManager
from scanner.scan import ScanRecord


class QuarantineWorker(QThread):
    """Run one quarantine, restore, or permanent-delete operation."""

    completed = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        action: str,
        parent: QObject | None = None,
        record: ScanRecord | None = None,
        record_id: str | None = None,
        manager: QuarantineManager | None = None,
    ) -> None:
        super().__init__(parent)
        self.action = action
        self.record = record
        self.record_id = record_id
        self.manager = manager or QuarantineManager()

    def run(self) -> None:
        try:
            if self.action == "quarantine":
                if self.record is None:
                    raise ValueError("No detected scan result was provided.")
                result = self.manager.quarantine(self.record)
            elif self.action == "restore":
                if not self.record_id:
                    raise ValueError("No quarantine record was selected.")
                result = self.manager.restore(self.record_id)
            elif self.action == "delete":
                if not self.record_id:
                    raise ValueError("No quarantine record was selected.")
                self.manager.permanently_delete(self.record_id)
                result = self.record_id
            else:
                raise ValueError(f"Unsupported quarantine action: {self.action}")
            self.completed.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))
