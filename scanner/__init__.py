"""Local SHA-256 signature scanning engine for Sentinel Antivirus."""

from .scan import ScanRecord, ScanReport, ScanStatus, scan_file, scan_folder

__all__ = ["ScanRecord", "ScanReport", "ScanStatus", "scan_file", "scan_folder"]
