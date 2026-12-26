"""
Shared pytest fixtures for the ingestion test suite.

Every capture file used in tests is generated at test time using
Scapy's own packet-crafting and writing functions - nothing is
downloaded from the internet, nothing depends on Wireshark, and no
binary capture files are committed to the repository. This keeps
fixtures deterministic, license-clean, and easy to review (the
"capture" is just the Python code below).

See docs/DETECTION_CATALOG.md / DECISION_LOG.md for the project-wide
fixture strategy.
"""
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap, wrpcapng


def _make_packet(seq: int, timestamp: float):
    """Build one deterministic Ethernet/IP/TCP packet with a fixed timestamp."""
    pkt = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=40000 + seq, dport=443, seq=seq)
    )
    pkt.time = timestamp
    return pkt


@pytest.fixture
def multi_packet_pcap_path(tmp_path: Path) -> Path:
    """A valid, ordinary multi-packet PCAP file with distinct, ordered timestamps."""
    packets = [_make_packet(i, timestamp=1_700_000_000.0 + i) for i in range(5)]
    path = tmp_path / "multi_packet.pcap"
    wrpcap(str(path), packets)
    return path


@pytest.fixture
def single_packet_pcap_path(tmp_path: Path) -> Path:
    """A valid PCAP containing exactly one packet - duration must be 0."""
    packets = [_make_packet(0, timestamp=1_700_000_000.0)]
    path = tmp_path / "single_packet.pcap"
    wrpcap(str(path), packets)
    return path


@pytest.fixture
def same_timestamp_pcap_path(tmp_path: Path) -> Path:
    """A valid PCAP where every packet shares the same timestamp - duration must be 0."""
    packets = [_make_packet(i, timestamp=1_700_000_000.0) for i in range(3)]
    path = tmp_path / "same_timestamp.pcap"
    wrpcap(str(path), packets)
    return path


@pytest.fixture
def out_of_order_pcap_path(tmp_path: Path) -> Path:
    """
    A valid PCAP whose packets are not written in chronological order.
    Duration must still be computed as (max - min) and must never be
    negative.
    """
    timestamps = [1_700_000_005.0, 1_700_000_000.0, 1_700_000_010.0]
    packets = [_make_packet(i, ts) for i, ts in enumerate(timestamps)]
    path = tmp_path / "out_of_order.pcap"
    wrpcap(str(path), packets)
    return path


@pytest.fixture
def valid_pcapng_path(tmp_path: Path) -> Path:
    """A valid PCAPNG capture, written via Scapy's pcapng writer."""
    packets = [_make_packet(i, timestamp=1_700_000_100.0 + i) for i in range(3)]
    path = tmp_path / "valid.pcapng"
    wrpcapng(str(path), packets)
    return path


@pytest.fixture
def empty_capture_pcap_path(tmp_path: Path) -> Path:
    """
    A structurally valid PCAP (correct global header) containing zero
    packet records. Distinct from a zero-byte file - this exercises
    the EMPTY_CAPTURE path in inspect_capture(), not file-size validation.
    """
    path = tmp_path / "empty_capture.pcap"
    wrpcap(str(path), [])
    return path


@pytest.fixture
def zero_byte_file_path(tmp_path: Path) -> Path:
    """A genuinely empty (0-byte) file - exercises EMPTY_CAPTURE at the file-size check."""
    path = tmp_path / "zero_byte.pcap"
    path.write_bytes(b"")
    return path


@pytest.fixture
def invalid_file_masquerading_as_pcap_path(tmp_path: Path) -> Path:
    """
    An ordinary text file, saved with a `.pcap` extension. Validation
    must reject it based on magic bytes, never trusting the extension.
    """
    path = tmp_path / "not_actually_a_capture.pcap"
    path.write_bytes(b"This is a plain text file, not a packet capture.\n" * 5)
    return path


@pytest.fixture
def corrupted_capture_truncated_payload_path(tmp_path: Path, multi_packet_pcap_path: Path) -> Path:
    """
    A valid global header + one COMPLETE 16-byte packet record header
    declaring more payload bytes than are actually present before EOF.
    This is deterministically detected by structural_validator.py
    (declared incl_len exceeds remaining file bytes), independent of
    whatever Scapy's PcapReader happens to do with it.
    """
    original_bytes = multi_packet_pcap_path.read_bytes()
    truncated_bytes = original_bytes[: 24 + 16 + 5]
    path = tmp_path / "corrupted_truncated_payload.pcap"
    path.write_bytes(truncated_bytes)
    return path


@pytest.fixture
def corrupted_capture_truncated_header_path(tmp_path: Path, multi_packet_pcap_path: Path) -> Path:
    """
    A valid global header followed by only a PARTIAL (5 of 16 bytes)
    packet record header before EOF. Real Scapy tolerates this as a
    benign end-of-capture; structural_validator.py does not - it is
    treated as CORRUPTED_CAPTURE, since a declared record header is
    not fully present.
    """
    original_bytes = multi_packet_pcap_path.read_bytes()
    truncated_bytes = original_bytes[: 24 + 5]
    path = tmp_path / "corrupted_truncated_header.pcap"
    path.write_bytes(truncated_bytes)
    return path


# Backward-compatible alias for the original fixture name, still used
# by test files that only need "some" corrupted capture.
@pytest.fixture
def corrupted_capture_path(corrupted_capture_truncated_payload_path: Path) -> Path:
    return corrupted_capture_truncated_payload_path


@pytest.fixture
def corrupted_pcapng_truncated_block_path(tmp_path: Path, valid_pcapng_path: Path) -> Path:
    """
    A valid pcapng file with its final bytes chopped off, landing
    inside the last block's body/trailer. Cutting from the end (rather
    than a hardcoded byte offset) is robust to the exact block sizes
    the installed scapy version actually produces, while still
    guaranteeing a genuinely incomplete trailing block for
    structural_validator.py's pcapng block walker to detect.
    """
    original_bytes = valid_pcapng_path.read_bytes()
    truncated_bytes = original_bytes[:-15]
    path = tmp_path / "corrupted_truncated_block.pcapng"
    path.write_bytes(truncated_bytes)
    return path


@pytest.fixture
def missing_file_path(tmp_path: Path) -> Path:
    """A path that does not exist on disk."""
    return tmp_path / "does_not_exist.pcap"
