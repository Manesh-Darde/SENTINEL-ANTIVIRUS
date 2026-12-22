"""Qt worker that owns a watchdog monitor and relays callbacks through signals."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from monitoring.file_monitor import FileMonitor
from scanner.scan import ScanRecord


class MonitorWorker(QThread):
    """Keep watchdog and file-stability work off the GUI thread."""

    result_found = Signal(object)
    status_changed = Signal(str)
    started_monitoring = Signal(str)
    stopped_monitoring = Signal()
    failed = Signal(str)

    def __init__(
        self,
        folder: Path,
        parent: QObject | None = None,
        excluded_file_paths: tuple[Path | str, ...] = (),
        excluded_folder_paths: tuple[Path | str, ...] = (),
    ) -> None:
        super().__init__(parent)
        self.folder = folder
        self.excluded_file_paths = excluded_file_paths
        self.excluded_folder_paths = excluded_folder_paths
        self._stop_requested = threading.Event()
        self._stop_complete = threading.Event()
        self._stop_lock = threading.Lock()
        self._monitor: FileMonitor | None = None

    def run(self) -> None:
        monitor = FileMonitor(
            self.folder,
            result_callback=self._forward_result,
            status_callback=self.status_changed.emit,
            excluded_paths=self.excluded_file_paths + self.excluded_folder_paths,
        )
        self._monitor = monitor
        try:
            try:
                monitor.start()
            except Exception as exc:
                self.failed.emit(str(exc))
                return

            self.started_monitoring.emit(str(self.folder))
            self._stop_requested.wait()
            with self._stop_lock:
                monitor.stop()
            self.stopped_monitoring.emit()
        finally:
            self._monitor = None
            self._stop_complete.set()

    def request_stop(self) -> None:
        """Request one idempotent monitor stop."""
        self._stop_requested.set()

    @property
    def has_started_monitor(self) -> bool:
        return self._monitor is not None

    def wait_until_stopped(self, timeout: float = 10.0) -> bool:
        """Wait until the FileMonitor and its worker threads have stopped."""
        return self._stop_complete.wait(timeout)

    def _forward_result(self, record: ScanRecord) -> None:
        self.result_found.emit(record)
