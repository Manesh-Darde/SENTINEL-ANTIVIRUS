"""Persistent scan history for Sentinel Antivirus."""

from .history_store import HistoryStore
from .models import HistoryRecord

__all__ = ["HistoryRecord", "HistoryStore"]
