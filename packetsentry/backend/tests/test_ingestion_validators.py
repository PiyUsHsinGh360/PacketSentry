"""Tests for app.ingestion.validators - behavior, not just existence checks."""
import pytest

from app.ingestion.capture_metadata import CaptureFormat
from app.ingestion.errors import IngestionError, IngestionErrorCode
from app.ingestion.validators import validate_capture


def test_valid_pcap_is_accepted_and_format_detected(multi_packet_pcap_path):
    detected_format = validate_capture(multi_packet_pcap_path)
    assert detected_format == CaptureFormat.PCAP


def test_valid_pcapng_is_accepted_and_format_detected(valid_pcapng_path):
    detected_format = validate_capture(valid_pcapng_path)
    assert detected_format == CaptureFormat.PCAPNG


def test_missing_file_is_rejected(missing_file_path):
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(missing_file_path)
    assert exc_info.value.code == IngestionErrorCode.FILE_NOT_FOUND


def test_zero_byte_file_is_rejected_as_empty(zero_byte_file_path):
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(zero_byte_file_path)
    assert exc_info.value.code == IngestionErrorCode.EMPTY_CAPTURE


def test_non_capture_file_with_pcap_extension_is_rejected_by_content(
    invalid_file_masquerading_as_pcap_path,
):
    """
    The critical "do not trust the extension" test: this file is named
    `.pcap` but its content is plain text, so it must be rejected based
    on its magic bytes, not accepted because of its filename.
    """
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(invalid_file_masquerading_as_pcap_path)
    assert exc_info.value.code == IngestionErrorCode.UNSUPPORTED_FORMAT


def test_corrupted_capture_header_bytes_too_short_is_rejected(tmp_path):
    """A file with fewer than 4 bytes can't even contain a magic number."""
    path = tmp_path / "too_short.pcap"
    path.write_bytes(b"\x01\x02")
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE


def test_oversized_capture_is_rejected(tmp_path):
    from app.config import Settings

    small_limit_settings = Settings(max_capture_file_size_bytes=10)
    path = tmp_path / "too_big.pcap"
    # Valid PCAP magic bytes followed by enough padding to exceed the
    # (deliberately tiny, test-only) configured size limit.
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 50)

    with pytest.raises(IngestionError) as exc_info:
        validate_capture(path, settings=small_limit_settings)
    assert exc_info.value.code == IngestionErrorCode.OVERSIZED_CAPTURE


def test_valid_empty_pcap_is_rejected_as_empty(empty_capture_pcap_path):
    """Structurally valid global header, zero packet records -> EMPTY_CAPTURE."""
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(empty_capture_pcap_path)
    assert exc_info.value.code == IngestionErrorCode.EMPTY_CAPTURE


def test_truncated_packet_record_header_is_corrupted_not_empty(
    corrupted_capture_truncated_header_path,
):
    """
    A partial (not full 16-byte) trailing packet record header must be
    classified as CORRUPTED_CAPTURE by PacketSentry's own structural
    validator - independent of whether the installed Scapy version
    happens to tolerate this as a benign end-of-stream.
    """
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(corrupted_capture_truncated_header_path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE


def test_truncated_packet_payload_is_corrupted(corrupted_capture_truncated_payload_path):
    """A complete record header declaring more payload than is present -> CORRUPTED_CAPTURE."""
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(corrupted_capture_truncated_payload_path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE


def test_valid_nonempty_pcapng_is_accepted(valid_pcapng_path):
    assert validate_capture(valid_pcapng_path) == CaptureFormat.PCAPNG


def test_truncated_pcapng_block_is_corrupted(corrupted_pcapng_truncated_block_path):
    with pytest.raises(IngestionError) as exc_info:
        validate_capture(corrupted_pcapng_truncated_block_path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE
