"""
Structural capture-integrity validation.

Scapy's PcapReader is not a reliable signal for corruption: it treats
some truncated captures (e.g. a cut-off trailing packet record header)
as a benign end-of-stream rather than raising - which made it
impossible to reliably distinguish CORRUPTED_CAPTURE from
EMPTY_CAPTURE by relying on Scapy's exceptions alone (see
docs/DECISION_LOG.md ADR-012).

This module walks the capture's own byte structure directly -
lightweight and streaming-friendly (fixed-size reads plus seeks past
packet payloads, never loading full packet data into memory) - and is
the authoritative source of truth for:

    - CORRUPTED_CAPTURE: a declared header/record/block is not fully
      present in the file
    - EMPTY_CAPTURE: the file is structurally complete but contains
      zero packets
    - otherwise: structurally valid, safe to hand to PcapReader

PcapReader remains the mechanism actually used to read packet content
in pcap_reader.py - this module only answers "is the file structurally
sound", it never yields packet data itself.
"""
from __future__ import annotations

import struct
from pathlib import Path

from app.ingestion.capture_metadata import CaptureFormat
from app.ingestion.errors import IngestionError, IngestionErrorCode

# --- classic pcap ---

_PCAP_RECORD_HEADER_SIZE = 16  # ts_sec, ts_usec, incl_len, orig_len (4 bytes each)
_PCAP_GLOBAL_HEADER_SIZE = 24

_PCAP_ENDIAN_BY_MAGIC = {
    b"\xa1\xb2\xc3\xd4": ">",  # big-endian, microsecond resolution
    b"\xd4\xc3\xb2\xa1": "<",  # little-endian, microsecond resolution
    b"\xa1\xb2\x3c\x4d": ">",  # big-endian, nanosecond resolution
    b"\x4d\x3c\xb2\xa1": "<",  # little-endian, nanosecond resolution
}

# --- pcapng ---

_PCAPNG_SHB_BLOCK_TYPE = b"\x0a\x0d\x0d\x0a"  # palindromic - same bytes in either byte order
_PCAPNG_BOM_LITTLE = b"\x4d\x3c\x2b\x1a"  # 0x1A2B3C4D stored little-endian
_PCAPNG_BOM_BIG = b"\x1a\x2b\x3c\x4d"  # 0x1A2B3C4D stored big-endian
_PCAPNG_PACKET_BLOCK_TYPES = {0x00000002, 0x00000003, 0x00000006}  # PB, SPB, EPB


def validate_structural_integrity(path: Path, capture_format: CaptureFormat) -> int:
    """
    Walk the capture's structure and return its packet count.

    Raises IngestionError(CORRUPTED_CAPTURE) the moment any declared
    header, record, or block is not fully backed by bytes actually
    present in the file. Does not raise for a structurally complete
    file with zero packets - callers are responsible for turning a
    zero count into EMPTY_CAPTURE (see validators.validate_capture).
    """
    if capture_format == CaptureFormat.PCAP:
        return _validate_pcap_structure(path)
    return _validate_pcapng_structure(path)


def _validate_pcap_structure(path: Path) -> int:
    file_size = path.stat().st_size

    with path.open("rb") as f:
        magic = f.read(4)
        endian = _PCAP_ENDIAN_BY_MAGIC.get(magic)
        if endian is None:
            # Format detection already confirmed this file's magic
            # bytes elsewhere; reaching an unrecognized magic here
            # would indicate an internal inconsistency, not user input.
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has an unrecognized pcap magic number.",
            )

        rest_of_global_header = f.read(_PCAP_GLOBAL_HEADER_SIZE - 4)
        if len(rest_of_global_header) < _PCAP_GLOBAL_HEADER_SIZE - 4:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has a truncated pcap global header.",
            )

        offset = _PCAP_GLOBAL_HEADER_SIZE
        record_fmt = f"{endian}IIII"
        packet_count = 0

        while offset < file_size:
            record_header = f.read(_PCAP_RECORD_HEADER_SIZE)

            if len(record_header) == 0:
                break  # clean end of file exactly at a record boundary

            if len(record_header) < _PCAP_RECORD_HEADER_SIZE:
                raise IngestionError(
                    IngestionErrorCode.CORRUPTED_CAPTURE,
                    f"'{path.name}' has a truncated packet record header "
                    f"at byte offset {offset}.",
                )

            _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack(
                record_fmt, record_header
            )
            offset += _PCAP_RECORD_HEADER_SIZE

            if offset + incl_len > file_size:
                raise IngestionError(
                    IngestionErrorCode.CORRUPTED_CAPTURE,
                    f"'{path.name}' declares more packet data than is "
                    f"present in the file (record at offset {offset}).",
                )

            f.seek(incl_len, 1)  # skip payload without reading/retaining it
            offset += incl_len
            packet_count += 1

    return packet_count


def _read_block_header_and_body(
    f, endian: str, path_name: str, offset: int
) -> tuple[int, bytes, int]:
    """
    Read one pcapng block (type + length + body + trailing length),
    given a known byte order. Returns (block_type, body_bytes,
    total_block_length). Raises CORRUPTED_CAPTURE on any truncation or
    header/trailer length mismatch.
    """
    type_bytes = f.read(4)
    if len(type_bytes) < 4:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path_name}' has a truncated pcapng block type at offset {offset}.",
        )
    (block_type,) = struct.unpack(f"{endian}I", type_bytes)

    len_bytes = f.read(4)
    if len(len_bytes) < 4:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path_name}' has a truncated pcapng block length at offset {offset}.",
        )
    (total_len,) = struct.unpack(f"{endian}I", len_bytes)

    if total_len < 12:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path_name}' declares an impossible pcapng block length "
            f"({total_len}) at offset {offset}.",
        )

    body_len = total_len - 12
    body = f.read(body_len)
    if len(body) < body_len:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path_name}' has a truncated pcapng block body at offset {offset}.",
        )

    trailer = f.read(4)
    if len(trailer) < 4:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path_name}' has a truncated pcapng block trailer at offset {offset}.",
        )
    (trailer_len,) = struct.unpack(f"{endian}I", trailer)
    if trailer_len != total_len:
        raise IngestionError(
            IngestionErrorCode.CORRUPTED_CAPTURE,
            f"'{path_name}' has a pcapng block whose header length "
            f"({total_len}) does not match its trailing length "
            f"({trailer_len}) at offset {offset}.",
        )

    return block_type, body, total_len


def _validate_pcapng_structure(path: Path) -> int:
    file_size = path.stat().st_size

    with path.open("rb") as f:
        # Bootstrap: the Section Header Block's type field is
        # byte-order-invariant (0x0A0D0D0A reads identically either
        # way), but its length field is not. Read the byte-order magic
        # inside the SHB body first to determine endianness, then
        # reinterpret the already-read length field accordingly.
        block_type_bytes = f.read(4)
        if len(block_type_bytes) < 4 or block_type_bytes != _PCAPNG_SHB_BLOCK_TYPE:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' does not begin with a pcapng Section Header Block.",
            )

        raw_len_bytes = f.read(4)
        if len(raw_len_bytes) < 4:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has a truncated pcapng Section Header Block length.",
            )

        bom_bytes = f.read(4)
        if bom_bytes == _PCAPNG_BOM_LITTLE:
            endian = "<"
        elif bom_bytes == _PCAPNG_BOM_BIG:
            endian = ">"
        else:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has an invalid pcapng byte-order magic "
                "in its Section Header Block.",
            )

        (shb_total_len,) = struct.unpack(f"{endian}I", raw_len_bytes)
        if shb_total_len < 16:  # 8 (type+len) + 4 (bom) + 4 (trailer), minimum
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' declares an impossible Section Header Block length.",
            )

        remaining_shb_body = shb_total_len - 12 - 4  # already consumed bom (4 bytes)
        rest_of_shb_body = f.read(remaining_shb_body)
        if len(rest_of_shb_body) < remaining_shb_body:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has a truncated Section Header Block body.",
            )

        shb_trailer = f.read(4)
        if len(shb_trailer) < 4:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has a truncated Section Header Block trailer.",
            )
        (shb_trailer_len,) = struct.unpack(f"{endian}I", shb_trailer)
        if shb_trailer_len != shb_total_len:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{path.name}' has a Section Header Block length mismatch.",
            )

        offset = shb_total_len
        packet_count = 0

        while offset < file_size:
            block_type, _body, total_len = _read_block_header_and_body(
                f, endian, path.name, offset
            )
            if block_type in _PCAPNG_PACKET_BLOCK_TYPES:
                packet_count += 1
            offset += total_len

    return packet_count
