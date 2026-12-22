"""Data model for persistent scan-history records."""

from dataclasses import dataclass


@dataclass(frozen=True)
class HistoryRecord:
    id: int
    filename: str
    file_path: str
    sha256: str
    scan_status: str
    detection_name: str
    scan_source: str
    scan_timestamp: str
    error_message: str
