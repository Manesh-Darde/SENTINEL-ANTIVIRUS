"""Data models for persistent quarantine records."""

from dataclasses import dataclass


@dataclass(frozen=True)
class QuarantineRecord:
    id: str
    original_path: str
    original_filename: str
    quarantined_path: str
    sha256: str
    detection_name: str
    quarantined_at: str
    status: str = "QUARANTINED"
