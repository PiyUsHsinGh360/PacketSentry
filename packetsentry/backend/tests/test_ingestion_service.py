"""
Tests for app.ingestion.service - the public ingestion boundary.

Focused on end-to-end behavior: file in, correct CaptureMetadata (or
the correct IngestionError) out.
"""
import pytest

from app.ingestion.capture_metadata import CaptureFormat, CaptureStatus
from app.ingestion.errors import IngestionError, IngestionErrorCode
from app.ingestion.service import inspect_capture, stream_capture, validate_capture_file


def test_inspect_multi_packet_pcap_reports_correct_metadata(multi_packet_pcap_path):
    metadata = inspect_capture(multi_packet_pcap_path)

    assert metadata.format == CaptureFormat.PCAP
    assert metadata.packet_count == 5
    assert metadata.status == CaptureStatus.VALID
    assert metadata.file_name == "multi_packet.pcap"
    assert metadata.file_size_bytes > 0
    # 5 packets at t=1_700_000_000..1_700_000_004 -> duration of 4s.
    assert metadata.duration_seconds == pytest.approx(4.0)
    assert metadata.first_packet_timestamp == pytest.approx(1_700_000_000.0)
    assert metadata.last_packet_timestamp == pytest.approx(1_700_000_004.0)


def test_inspect_pcapng_reports_correct_format_and_count(valid_pcapng_path):
    metadata = inspect_capture(valid_pcapng_path)
    assert metadata.format == CaptureFormat.PCAPNG
    assert metadata.packet_count == 3


def test_inspect_single_packet_capture_has_zero_duration(single_packet_pcap_path):
    metadata = inspect_capture(single_packet_pcap_path)
    assert metadata.packet_count == 1
    assert metadata.duration_seconds == 0.0


def test_inspect_same_timestamp_capture_has_zero_duration(same_timestamp_pcap_path):
    metadata = inspect_capture(same_timestamp_pcap_path)
    assert metadata.packet_count == 3
    assert metadata.duration_seconds == 0.0


def test_inspect_out_of_order_capture_has_nonnegative_duration(out_of_order_pcap_path):
    """
    Packets are written out of chronological order (t=5, 0, 10). The
    computed duration must reflect (max - min) = 10, and must never be
    negative regardless of the order packets were physically stored in.
    """
    metadata = inspect_capture(out_of_order_pcap_path)
    assert metadata.duration_seconds == pytest.approx(10.0)
    assert metadata.duration_seconds >= 0
    assert metadata.first_packet_timestamp == pytest.approx(1_700_000_000.0)
    assert metadata.last_packet_timestamp == pytest.approx(1_700_000_010.0)


def test_inspect_empty_capture_raises_empty_capture_error(empty_capture_pcap_path):
    """A structurally valid PCAP header with zero packet records is rejected."""
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(empty_capture_pcap_path)
    assert exc_info.value.code == IngestionErrorCode.EMPTY_CAPTURE


def test_inspect_zero_byte_file_raises_empty_capture_error(zero_byte_file_path):
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(zero_byte_file_path)
    assert exc_info.value.code == IngestionErrorCode.EMPTY_CAPTURE


def test_inspect_invalid_file_raises_unsupported_format_error(
    invalid_file_masquerading_as_pcap_path,
):
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(invalid_file_masquerading_as_pcap_path)
    assert exc_info.value.code == IngestionErrorCode.UNSUPPORTED_FORMAT


def test_inspect_corrupted_capture_raises_corrupted_capture_error(corrupted_capture_path):
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(corrupted_capture_path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE


def test_inspect_truncated_record_header_raises_corrupted_capture_error(
    corrupted_capture_truncated_header_path,
):
    """
    A partial trailing packet record header must be caught by
    PacketSentry's own structural validator and never misclassified
    as EMPTY_CAPTURE, regardless of whether the installed Scapy
    version tolerates it silently.
    """
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(corrupted_capture_truncated_header_path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE


def test_inspect_truncated_pcapng_block_raises_corrupted_capture_error(
    corrupted_pcapng_truncated_block_path,
):
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(corrupted_pcapng_truncated_block_path)
    assert exc_info.value.code == IngestionErrorCode.CORRUPTED_CAPTURE


def test_inspect_missing_file_raises_file_not_found_error(missing_file_path):
    with pytest.raises(IngestionError) as exc_info:
        inspect_capture(missing_file_path)
    assert exc_info.value.code == IngestionErrorCode.FILE_NOT_FOUND


def test_validate_capture_file_returns_format_for_valid_file(multi_packet_pcap_path):
    assert validate_capture_file(multi_packet_pcap_path) == CaptureFormat.PCAP


def test_stream_capture_yields_every_packet(multi_packet_pcap_path):
    streamed = list(stream_capture(multi_packet_pcap_path))
    assert len(streamed) == 5
    assert all(p.length > 0 for p in streamed)


def test_stream_capture_validates_before_streaming(invalid_file_masquerading_as_pcap_path):
    """stream_capture must reject invalid input up front, not partway through iteration."""
    with pytest.raises(IngestionError) as exc_info:
        list(stream_capture(invalid_file_masquerading_as_pcap_path))
    assert exc_info.value.code == IngestionErrorCode.UNSUPPORTED_FORMAT
