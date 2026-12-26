"""
Capture metadata model.

This is the durable, lightweight output of the ingestion layer. It
never contains raw packets or packet payloads - only summary
information later stages (normalization, the API, the dashboard) can
build on.
"""
from enum import Enum

from pydantic import BaseModel


class CaptureFormat(str, Enum):
    """Supported capture file formats, determined from content, not extension."""

    PCAP = "PCAP"
    PCAPNG = "PCAPNG"


class CaptureStatus(str, Enum):
    """Result of processing a capture through the ingestion layer."""

    VALID = "VALID"
    REJECTED = "REJECTED"


class CaptureMetadata(BaseModel):
    """
    Summary information about a single capture file.

    Timestamps are stored as raw epoch seconds (UTC, timezone-agnostic)
    exactly as Scapy reports them from the capture - PacketSentry never
    invents or assumes a local timezone for capture data.
    """

    capture_id: str
    file_name: str
    file_size_bytes: int
    format: CaptureFormat
    packet_count: int
    first_packet_timestamp: float | None
    last_packet_timestamp: float | None
    duration_seconds: float
    status: CaptureStatus

    model_config = {"use_enum_values": False}
