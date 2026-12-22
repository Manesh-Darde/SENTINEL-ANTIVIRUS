"""Safe persistent quarantine management for Sentinel Antivirus."""

from .models import QuarantineRecord
from .quarantine_manager import QuarantineManager

__all__ = ["QuarantineManager", "QuarantineRecord"]
