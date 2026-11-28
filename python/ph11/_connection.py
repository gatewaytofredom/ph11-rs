"""Compatibility shim for h11._connection imports (e.g. uvicorn)."""

from __future__ import annotations

from ph11 import Connection
from ph11._sentinels import NEED_DATA, PAUSED

DEFAULT_MAX_INCOMPLETE_EVENT_SIZE = 16 * 1024

__all__ = ["Connection", "NEED_DATA", "PAUSED", "DEFAULT_MAX_INCOMPLETE_EVENT_SIZE"]
