"""
Normalization result model.

Normalizing one malformed packet must never abort processing of the
whole capture. Callers get a NormalizationResult back for every
packet and check `.success` - they never need try/except to keep
iterating the stream.
"""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel

from app.normalization.packet_model import Packet


class NormalizationWarningCode(str, Enum):
    MALFORMED_PACKET = "MALFORMED_PACKET"
    UNSUPPORTED_LINK_LAYER = "UNSUPPORTED_LINK_LAYER"


class NormalizationWarning(BaseModel):
    packet_index: int
    timestamp: Optional[float] = None
    code: NormalizationWarningCode
    reason: str  # human-readable, never a raw stack trace


class NormalizationResult(BaseModel):
    """
    Exactly one of `packet` / `warning` is set. `success` tells the
    caller which without needing to inspect both.
    """

    success: bool
    packet_index: int
    packet: Optional[Packet] = None
    warning: Optional[NormalizationWarning] = None