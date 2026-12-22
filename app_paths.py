"""Resolve bundled resources and writable application data locations."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def application_root() -> Path:
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS"))
    return Path(__file__).resolve().parent


def user_data_dir() -> Path:
    if not is_frozen():
        return application_root()

    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
    return base / "SENTINEL"


def resource_path(*parts: str) -> Path:
    return application_root().joinpath(*parts)


def default_database_path(filename: str) -> Path:
    base = user_data_dir()
    if not is_frozen():
        base /= "data"
    return base / filename
