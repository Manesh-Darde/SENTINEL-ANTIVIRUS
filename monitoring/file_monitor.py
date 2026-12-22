"""Watch a user-selected folder and scan stable file events via the existing scanner."""

from __future__ import annotations

import os
import stat as stat_module
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from app_paths import user_data_dir
from scanner.scan import ScanRecord, ScanStatus, scan_file


APP_ROOT = user_data_dir()
_APP_OUTPUT_FOLDERS = tuple(APP_ROOT / name for name in ("logs", "reports", "quarantine"))
_IGNORED_DIRECTORY_NAMES = {".git", ".venv", "__pycache__"}

class _FileEventHandler(FileSystemEventHandler):
    """Forward only user-file creation, modification, and move-in events."""

    def __init__(self, owner: FileMonitor) -> None:
        super().__init__()
        self._owner = owner

    def on_created(self, event: FileSystemEvent) -> None:
        self._queue_if_file(event, event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._queue_if_file(event, event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._queue_if_file(event, getattr(event, "dest_path", ""))

    def _queue_if_file(self, event: FileSystemEvent, source_path: str | bytes) -> None:
        if event.is_directory or not source_path:
            return
        self._owner.queue_path(Path(os.fsdecode(source_path)))


class FileMonitor:
    """Watch one explicitly selected directory and scan stable files.

    Callbacks run on the monitor's background processing thread. GUI callers
    should forward callback values into the UI using queued Qt signals.
    """

    def __init__(
        self,
        folder: Path | str,
        result_callback: Callable[[ScanRecord], None],
        status_callback: Callable[[str], None] | None = None,
        excluded_paths: tuple[Path | str, ...] = (),
        stable_seconds: float = 1.0,
        stable_timeout: float = 30.0,
    ) -> None:
        self._selected_folder = Path(folder).expanduser().absolute()
        self.folder = self._selected_folder.resolve(strict=False)
        self._result_callback = result_callback
        self._status_callback = status_callback
        self._stable_seconds = max(0.1, stable_seconds)
        self._stable_timeout = max(self._stable_seconds, stable_timeout)
        self._excluded_paths = tuple(Path(path).expanduser().resolve(strict=False) for path in excluded_paths)

        self._observer: BaseObserver | None = None
        self._processor: threading.Thread | None = None
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._pending: deque[Path] = deque()
        self._queued: set[str] = set()
        self._dirty: set[str] = set()
        self._last_fingerprints: dict[str, tuple[int, int]] = {}
        self._stopping = threading.Event()
        self._stopped = threading.Event()
        self._stop_lock = threading.Lock()
        self._active = False

    @property
    def is_running(self) -> bool:
        """Whether the filesystem observer and processing thread are active."""
        return self._active and not self._stopping.is_set()

    def start(self) -> None:
        """Begin recursive monitoring for the selected folder."""
        if self.is_running:
            return
        if not self.folder.exists() or not self.folder.is_dir():
            raise NotADirectoryError(f"Selected monitoring folder is unavailable: {self.folder}")
        if _is_link_or_junction(self._selected_folder):
            raise ValueError("Monitoring a symbolic-link folder is not supported.")
        if self._is_excluded(self.folder):
            raise ValueError(f"Monitoring this application output folder is not allowed: {self.folder}")

        self._stopping.clear()
        self._stopped.clear()
        observer = Observer()
        observer.schedule(_FileEventHandler(self), str(self.folder), recursive=True)
        self._observer = observer
        self._active = True
        try:
            observer.start()
        except Exception:
            self._active = False
            self._observer = None
            raise
        self._processor = threading.Thread(target=self._process_queue, name="SentinelFileScanner", daemon=True)
        self._processor.start()
        self._publish_status(f"Monitoring started: {self.folder}")

    def stop(self) -> None:
        """Stop watching and discard queued but not-yet-scanned filesystem events exactly once."""
        with self._stop_lock:
            if self._stopped.is_set():
                return
            if not self._active and self._observer is None:
                self._stopping.set()
                self._stopped.set()
                return
            self._stopping.set()
            with self._condition:
                self._pending.clear()
                self._queued.clear()
                self._dirty.clear()
                self._condition.notify_all()

            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=5)
                self._observer = None
            if self._processor is not None and self._processor is not threading.current_thread():
                self._processor.join()
                self._processor = None
            self._active = False
            self._stopped.set()
            self._publish_status("Monitoring stopped")

    def queue_path(self, path: Path) -> None:
        """Queue a filesystem event unless stopped, excluded, or already queued."""
        if not self.is_running:
            return
        if self._is_excluded(path):
            self._publish_status(f"Skipped excluded path: {path}")
            return
        event_path = path.expanduser().absolute()
        if _has_linked_parent(event_path, self._selected_folder):
            return
        try:
            relative = event_path.resolve(strict=False).relative_to(self.folder)
        except ValueError:
            return
        if any(part.casefold() in _IGNORED_DIRECTORY_NAMES for part in relative.parts[:-1]):
            return

        key = self._key(path)
        with self._condition:
            if self._stopping.is_set():
                return
            if key in self._queued:
                self._dirty.add(key)
                return
            self._queued.add(key)
            self._pending.append(path)
            self._condition.notify()

    def _process_queue(self) -> None:
        while not self._stopping.is_set():
            with self._condition:
                while not self._pending and not self._stopping.is_set():
                    self._condition.wait(timeout=0.25)
                if self._stopping.is_set():
                    break
                path = self._pending.popleft()
                key = self._key(path)

            try:
                is_stable, stability_error = self._wait_until_stable(path)
                if not is_stable:
                    if stability_error and not self._stopping.is_set():
                        self._result_callback(
                            ScanRecord(str(path), ScanStatus.ERROR, error=stability_error)
                        )
                    continue
                if self._stopping.is_set() or self._is_excluded(path):
                    continue

                try:
                    stat = path.stat()
                except OSError as exc:
                    self._result_callback(ScanRecord(str(path), ScanStatus.ERROR, error=str(exc)))
                    continue
                if not path.is_file():
                    continue

                fingerprint = (stat.st_size, stat.st_mtime_ns)
                if self._last_fingerprints.get(key) == fingerprint:
                    continue
                if self._stopping.is_set():
                    break

                record = scan_file(path)
                if self._stopping.is_set():
                    break
                try:
                    after_scan = path.stat()
                except OSError:
                    with self._condition:
                        self._dirty.add(key)
                    continue
                if (after_scan.st_size, after_scan.st_mtime_ns) != fingerprint:
                    # The file changed during hashing: discard that result and
                    # wait for the newer version to become stable before retrying.
                    with self._condition:
                        self._dirty.add(key)
                    continue
                self._last_fingerprints[key] = fingerprint
                self._result_callback(record)
            finally:
                with self._condition:
                    self._queued.discard(key)
                    if key in self._dirty and not self._stopping.is_set():
                        self._dirty.discard(key)
                        self._queued.add(key)
                        self._pending.append(path)
                        self._condition.notify()

    def _wait_until_stable(self, path: Path) -> tuple[bool, str]:
        """Wait for size and modification time to settle before scanning."""
        deadline = time.monotonic() + self._stable_timeout
        previous: tuple[int, int] | None = None
        stable_since: float | None = None
        last_error = ""
        while time.monotonic() < deadline and not self._stopping.is_set():
            try:
                if self._is_excluded(path) or _is_link_or_junction(path):
                    return False, ""
                stat = path.stat()
                if not stat_module.S_ISREG(stat.st_mode):
                    return False, ""
                current = (stat.st_size, stat.st_mtime_ns)
                last_error = ""
            except FileNotFoundError:
                return False, ""
            except OSError as exc:
                stable_since = None
                previous = None
                last_error = str(exc)
                self._stopping.wait(self._stable_seconds)
                continue

            now = time.monotonic()
            if current == previous:
                if stable_since is None:
                    stable_since = now
                elif now - stable_since >= self._stable_seconds:
                    return True, ""
            else:
                previous = current
                stable_since = now
            self._stopping.wait(min(0.15, self._stable_seconds))
        return False, last_error

    def _is_excluded(self, path: Path) -> bool:
        candidate = path.resolve(strict=False)
        if any(_is_same_or_child(candidate, excluded) for excluded in self._excluded_paths):
            return True
        if any(_is_same_or_child(candidate, output_folder) for output_folder in _APP_OUTPUT_FOLDERS):
            return True
        return False

    @staticmethod
    def _key(path: Path) -> str:
        return os.path.normcase(str(path.resolve(strict=False)))

    def _publish_status(self, message: str) -> None:
        if self._status_callback is not None:
            self._status_callback(message)


def _is_same_or_child(path: Path, parent: Path) -> bool:
    """Compare Windows paths without allowing string-prefix false positives."""
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _is_link_or_junction(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or (callable(is_junction) and bool(is_junction()))


def _has_linked_parent(path: Path, root: Path) -> bool:
    """Reject events reached through symlinked directories or junctions."""
    current = path
    while current != root and _is_same_or_child(current, root):
        if _is_link_or_junction(current):
            return True
        current = current.parent
    return False


