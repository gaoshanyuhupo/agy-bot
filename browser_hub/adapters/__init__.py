"""Browser Hub engine & egress adapters (pure Python 3.11+ stdlib)."""

from __future__ import annotations

from .camoufox import CamoufoxAdapter, CamoufoxError
from .egress_pool import EgressPoolAdapter, EgressPoolError
from .external_chromium import ExternalChromiumAdapter, ExternalChromiumError

__all__ = [
    "CamoufoxAdapter",
    "CamoufoxError",
    "ExternalChromiumAdapter",
    "ExternalChromiumError",
    "EgressPoolAdapter",
    "EgressPoolError",
]
