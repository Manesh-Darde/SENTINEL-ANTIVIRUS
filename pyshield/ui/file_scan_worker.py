"""Background worker for scanning one selected file."""

from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from scanner.scan import ScanRecord, scan_file


class FileScanWorker(QThread):
    """Hash one regular file without blocking the File Scanner page."""

    completed = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        file_path: Path,
        parent: QObject | None = None,
        excluded_file_paths: tuple[Path | str, ...] = (),
        excluded_folder_paths: tuple[Path | str, ...] = (),
    ) -> None:
        super().__init__(parent)
        self.file_path = file_path
        self.excluded_file_paths = excluded_file_paths
        self.excluded_folder_paths = excluded_folder_paths

    def run(self) -> None:
        try:
            record: ScanRecord = scan_file(
                self.file_path,
                excluded_file_paths=self.excluded_file_paths,
                excluded_folder_paths=self.excluded_folder_paths,
            )
            self.completed.emit(record)
        except Exception as exc:
            self.failed.emit(str(exc))
