"""
Public ingestion service.

This is the ONLY module the rest of PacketSentry should call to work
with capture files. Nothing outside `app/ingestion/` should import
`PcapReader`, Scapy, or the validators directly - that keeps the
packet-parsing implementation free to evolve without touching flow
reconstruction, detection, the API, or anything else downstream.

Three functions:
- validate_capture_file(path)  -> confirms the file is safe/valid to process
- inspect_capture(path)        -> validates AND computes CaptureMetadata
- stream_capture(path)         -> validates, then yields StreamedPacket one at a time
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Iterator

from app.ingestion.capture_metadata import CaptureFormat, CaptureMetadata, CaptureStatus
from app.ingestion.errors import IngestionError, IngestionErrorCode
from app.ingestion.pcap_reader import PacketReader, StreamedPacket
from app.ingestion.validators import validate_capture


def validate_capture_file(path: Path) -> CaptureFormat:
    """
    Confirm `path` is a readable, appropriately-sized, genuinely
    pcap/pcapng-formatted file (checked via magic bytes, never via
    extension). Raises IngestionError if not. Returns the detected
    format if it is.
    """
    return validate_capture(path)


def stream_capture(path: Path) -> Iterator[StreamedPacket]:
    """
    Validate `path`, then yield each packet in the capture one at a
    time via constant-memory streaming (Scapy's PcapReader, not
    rdpcap). Intended for later stages (normalization, flow
    reconstruction) to consume directly.
    """
    validate_capture(path)  # raises before any packet parsing begins

    with PacketReader(path) as reader:
        yield from reader


def inspect_capture(path: Path) -> CaptureMetadata:
    """
    Validate `path` and compute its CaptureMetadata by streaming
    through every packet once (constant memory - packets are not
    retained).

    first_packet_timestamp / last_packet_timestamp are computed as the
    minimum and maximum timestamps observed across the whole capture,
    not simply the first and last packets read. This guarantees
    duration_seconds is never negative even for a capture whose
    packets are not in strict chronological order.

    Raises IngestionError(EMPTY_CAPTURE) if the file is structurally a
    valid capture but contains zero packets.
    """
    capture_format = validate_capture(path)

    packet_count = 0
    min_timestamp: float | None = None
    max_timestamp: float | None = None

    with PacketReader(path) as reader:
        for packet in reader:
            packet_count += 1
            if min_timestamp is None or packet.timestamp < min_timestamp:
                min_timestamp = packet.timestamp
            if max_timestamp is None or packet.timestamp > max_timestamp:
                max_timestamp = packet.timestamp

    if packet_count == 0:
        raise IngestionError(
            IngestionErrorCode.EMPTY_CAPTURE,
            f"'{path.name}' is a valid capture file but contains no packets.",
        )

    duration = 0.0
    if min_timestamp is not None and max_timestamp is not None:
        duration = max(0.0, max_timestamp - min_timestamp)

    return CaptureMetadata(
        capture_id=str(uuid.uuid4()),
        file_name=path.name,
        file_size_bytes=path.stat().st_size,
        format=capture_format,
        packet_count=packet_count,
        first_packet_timestamp=min_timestamp,
        last_packet_timestamp=max_timestamp,
        duration_seconds=duration,
        status=CaptureStatus.VALID,
    )
