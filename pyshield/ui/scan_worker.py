"""QThread adapter that runs folder scanning without blocking the dashboard."""

from pathlib import Path

from PySide6.QtCore import QThread, Signal

from scanner.scan import ScanRecord, ScanReport, scan_folder


class ScanWorker(QThread):
    """Run one folder scan on a worker thread and forward progress/results."""

    progress = Signal(int, int, object)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        folder: Path,
        parent=None,
        excluded_file_paths: tuple[Path | str, ...] = (),
        excluded_folder_paths: tuple[Path | str, ...] = (),
    ) -> None:
        super().__init__(parent)
        self.folder = folder
        self.excluded_file_paths = excluded_file_paths
        self.excluded_folder_paths = excluded_folder_paths

    def run(self) -> None:
        try:
            report = scan_folder(
                self.folder,
                progress_callback=self._forward_progress,
                excluded_file_paths=self.excluded_file_paths,
                excluded_folder_paths=self.excluded_folder_paths,
            )
            self.completed.emit(report)
        except Exception as exc:  # Keep unexpected scan errors from crashing the GUI thread.
            self.failed.emit(str(exc))

    def _forward_progress(self, current: int, total: int, record: ScanRecord) -> None:
        self.progress.emit(current, total, record)
