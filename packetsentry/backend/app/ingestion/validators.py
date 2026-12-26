"""
Capture validation.

Validates a candidate capture file BEFORE any Scapy parsing is
attempted. Validation here is deliberately cheap (file existence,
size, and the first few magic bytes) - it exists to reject obviously
bad input fast and to avoid depending on file extensions, which are
just an untrusted hint, never used to decide whether a file is safe or
valid to process.

Content-level corruption that only reveals itself once Scapy actually
tries to parse the packet stream (e.g. a truncated packet capture with
a valid header) is caught separately in pcap_reader.py and re-raised
as the same IngestionError types defined here.
"""
from pathlib import Path

from app.config import Settings, get_settings
from app.ingestion.capture_metadata import CaptureFormat
from app.ingestion.errors import IngestionError, IngestionErrorCode
from app.ingestion.structural_validator import validate_structural_integrity

# Classic pcap global header magic numbers (first 4 bytes), covering
# both byte orders and both microsecond/nanosecond timestamp variants.
_PCAP_MAGIC_BYTES = {
    b"\xa1\xb2\xc3\xd4",  # big-endian, microsecond resolution
    b"\xd4\xc3\xb2\xa1",  # little-endian, microsecond resolution
    b"\xa1\xb2\x3c\x4d",  # big-endian, nanosecond resolution
    b"\x4d\x3c\xb2\xa1",  # little-endian, nanosecond resolution
}

# pcapng files begin with a Section Header Block, whose block type
# field is always 0x0A0D0D0A regardless of the file's byte order.
_PCAPNG_MAGIC_BYTES = b"\x0a\x0d\x0d\x0a"

# Minimum bytes required to even contain a pcap global header (24
# bytes) or a pcapng Section Header Block's fixed fields (well over
# 24 bytes) - anything smaller cannot possibly be a valid capture.
_MIN_HEADER_BYTES = 24


def detect_format(path: Path) -> CaptureFormat:
    """
    Determine capture format from the file's magic bytes.

    Raises IngestionError(UNSUPPORTED_FORMAT) if the content does not
    match a known pcap/pcapng signature. The file's extension is never
    consulted here - a file named `malware.pcap` containing arbitrary
    bytes must be rejected the same way a file with no extension would
    be.
    """
    try:
        with path.open("rb") as handle:
            header = handle.read(_MIN_HEADER_BYTES)
    except OSError as exc:
        raise IngestionError(
            IngestionErrorCode.UNREADABLE_FILE,
            f"Could not read '{path.name}' to inspect its format.",
        ) from exc

    if len(header) < 4:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path.name}' is too small to contain a valid capture header.",
        )

    magic = header[:4]

    if magic in _PCAP_MAGIC_BYTES:
        return CaptureFormat.PCAP

    if magic == _PCAPNG_MAGIC_BYTES:
        return CaptureFormat.PCAPNG

    raise IngestionError(
        IngestionErrorCode.UNSUPPORTED_FORMAT,
        f"'{path.name}' does not match a known PCAP or PCAPNG signature.",
    )


def validate_capture(path: Path, settings: Settings | None = None) -> CaptureFormat:
    """
    Run all pre-parse validation checks on a candidate capture file.

    Returns the detected CaptureFormat if the file passes every check.
    Raises IngestionError with a specific code otherwise. This is the
    single entry point later stages should call before attempting to
    read a capture - never rely on the file extension alone.

    Structural integrity (are all declared headers/records/blocks
    actually backed by bytes present in the file?) is checked
    deterministically here, rather than relying on Scapy's PcapReader
    to raise on truncation - PcapReader tolerates some forms of
    truncation as a benign end-of-capture, which made it unreliable
    for distinguishing CORRUPTED_CAPTURE from EMPTY_CAPTURE. See
    docs/DECISION_LOG.md ADR-012.
    """
    settings = settings or get_settings()

    if not path.exists():
        raise IngestionError(
            IngestionErrorCode.FILE_NOT_FOUND,
            f"No file found at '{path}'.",
        )

    if not path.is_file():
        raise IngestionError(
            IngestionErrorCode.UNREADABLE_FILE,
            f"'{path}' is not a regular file.",
        )

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise IngestionError(
            IngestionErrorCode.UNREADABLE_FILE,
            f"Could not read file size for '{path.name}'.",
        ) from exc

    if file_size == 0:
        raise IngestionError(
            IngestionErrorCode.EMPTY_CAPTURE,
            f"'{path.name}' is empty (0 bytes).",
        )

    if file_size > settings.max_capture_file_size_bytes:
        limit_mb = settings.max_capture_file_size_bytes // (1024 * 1024)
        raise IngestionError(
            IngestionErrorCode.OVERSIZED_CAPTURE,
            f"'{path.name}' exceeds the configured {limit_mb} MiB capture size limit.",
        )

    capture_format = detect_format(path)  # raises UNSUPPORTED_FORMAT / CORRUPTED_CAPTURE

    packet_count = validate_structural_integrity(path, capture_format)
    if packet_count == 0:
        raise IngestionError(
            IngestionErrorCode.EMPTY_CAPTURE,
            f"'{path.name}' is a structurally valid capture but contains no packets.",
        )

    return capture_format
