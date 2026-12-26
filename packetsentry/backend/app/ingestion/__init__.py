"""
PacketSentry ingestion layer.

Public surface (import from here, not from submodules):

    from app.ingestion import (
        validate_capture_file,
        inspect_capture,
        stream_capture,
        CaptureMetadata,
        CaptureFormat,
        CaptureStatus,
        IngestionError,
        IngestionErrorCode,
        StreamedPacket,
    )

This layer only knows how to validate, open, and stream a capture
file and summarize it as CaptureMetadata. It has no knowledge of
flows, protocols, or detections - those belong to later stages.
"""
from app.ingestion.capture_metadata import CaptureFormat, CaptureMetadata, CaptureStatus
from app.ingestion.errors import IngestionError, IngestionErrorCode
from app.ingestion.pcap_reader import StreamedPacket
from app.ingestion.service import inspect_capture, stream_capture, validate_capture_file

__all__ = [
    "validate_capture_file",
    "inspect_capture",
    "stream_capture",
    "CaptureMetadata",
    "CaptureFormat",
    "CaptureStatus",
    "IngestionError",
    "IngestionErrorCode",
    "StreamedPacket",
]
