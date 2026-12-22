"""Data models for Sentinel settings and exclusions."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ApplicationSettings:
    show_status_notifications: bool = True
    confirm_quarantine: bool = True
    confirm_restore: bool = True
    confirm_permanent_delete: bool = True


@dataclass(frozen=True)
class ScanSettings:
    skip_symlinks: bool = True
    verify_hashes: bool = True


@dataclass(frozen=True)
class ExclusionEntry:
    id: int
    path: str
    kind: str
