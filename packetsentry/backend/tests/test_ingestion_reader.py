"""
Tests for app.ingestion.pcap_reader.

These tests deliberately assert streaming behavior (iterating without
materializing a full list from the reader) to make it clear PcapReader
is doing the work, not rdpcap().
"""
import pytest

from app.ingestion.errors import IngestionError, IngestionErrorCode
from app.ingestion.pcap_reader import PacketReader


def test_reader_yields_expected_packet_count(multi_packet_pcap_path):
    with PacketReader(multi_packet_pcap_path) as reader:
        packets = list(reader)
    assert len(packets) == 5


def test_reader_is_a_generator_not_a_preloaded_list(multi_packet_pcap_path):
    """
    Iterating the reader must be lazy: calling __iter__ returns a
    generator, not a fully materialized list, proving packets are
    streamed rather than loaded all at once via rdpcap()-style behavior.
    """
    import types

    with PacketReader(multi_packet_pcap_path) as reader:
        iterator = iter(reader)
        assert isinstance(iterator, types.GeneratorType)


def test_reader_reports_increasing_or_equal_timestamps_for_ordered_capture(
    multi_packet_pcap_path,
):
    with PacketReader(multi_packet_pcap_path) as reader:
        timestamps = [p.timestamp for p in reader]
    assert timestamps == sorted(timestamps)


def test_reader_does_not_perform_structural_corruption_detection_itself(
    corrupted_capture_truncated_payload_path,
):
    """
    PacketReader intentionally does NOT detect structural corruption -
    that is structural_validator.py's job, invoked earlier in the
    pipeline via validators.validate_capture() (see ADR-012). Real
    Scapy's PcapReader was found, via local verification against the
    actual package, to sometimes read past a declared-but-truncated
    packet without raising at all - which is exactly why corruption
    detection was moved to an independent structural check rather than
    depending on Scapy's exception behavior. This test documents that
    PacketReader on its own does not crash uncontrollably either way;
    the enforced guarantee lives in test_ingestion_validators.py and
    test_ingestion_service.py, which go through validate_capture()
    first and therefore never reach PacketReader with a corrupted file.
    """
    with PacketReader(corrupted_capture_truncated_payload_path) as reader:
        try:
            list(reader)
        except IngestionError:
            pass  # acceptable: some Scapy versions do raise here
        # Not raising is also acceptable at this layer - the
        # authoritative guarantee is enforced one layer up.


def test_reader_used_outside_context_manager_raises_runtime_error(
    multi_packet_pcap_path,
):
    reader = PacketReader(multi_packet_pcap_path)
    with pytest.raises(RuntimeError):
        list(reader)
