"""Tests for app.features.arp_features.extract_arp_observations (Stage 10)."""
from app.features.arp_features import extract_arp_observations
from app.normalization.packet_model import ArpInfo, Packet


def _arp_packet(index, ts, sender_ip, sender_mac, target_ip=None, target_mac=None, operation=2):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=42,
        arp=ArpInfo(
            operation=operation,
            sender_ip=sender_ip,
            sender_mac=sender_mac,
            target_ip=target_ip,
            target_mac=target_mac,
        ),
    )


def _non_arp_packet(index, ts):
    return Packet(packet_index=index, timestamp=ts, packet_length=60)


def test_empty_packet_list_returns_empty():
    assert extract_arp_observations([]) == []


def test_non_arp_packets_are_skipped():
    packets = [_non_arp_packet(0, 0.0), _non_arp_packet(1, 1.0)]
    assert extract_arp_observations(packets) == []


def test_arp_packet_is_extracted_with_all_fields():
    packets = [
        _arp_packet(0, 100.0, "192.168.1.1", "aa:aa:aa:aa:aa:aa", "192.168.1.2", "bb:bb:bb:bb:bb:bb", operation=1)
    ]
    observations = extract_arp_observations(packets)
    assert len(observations) == 1
    obs = observations[0]
    assert obs.timestamp == 100.0
    assert obs.packet_index == 0
    assert obs.operation == 1
    assert obs.sender_ip == "192.168.1.1"
    assert obs.sender_mac == "aa:aa:aa:aa:aa:aa"
    assert obs.target_ip == "192.168.1.2"
    assert obs.target_mac == "bb:bb:bb:bb:bb:bb"


def test_gratuitous_arp_is_detected_when_sender_equals_target_ip():
    packets = [_arp_packet(0, 0.0, "192.168.1.1", "aa:aa:aa:aa:aa:aa", target_ip="192.168.1.1")]
    obs = extract_arp_observations(packets)
    assert obs[0].is_gratuitous is True


def test_non_gratuitous_arp_when_sender_differs_from_target_ip():
    packets = [_arp_packet(0, 0.0, "192.168.1.1", "aa:aa:aa:aa:aa:aa", target_ip="192.168.1.2")]
    obs = extract_arp_observations(packets)
    assert obs[0].is_gratuitous is False


def test_missing_target_ip_is_not_gratuitous():
    packets = [_arp_packet(0, 0.0, "192.168.1.1", "aa:aa:aa:aa:aa:aa", target_ip=None)]
    obs = extract_arp_observations(packets)
    assert obs[0].is_gratuitous is False


def test_capture_order_is_preserved():
    packets = [
        _arp_packet(0, 0.0, "192.168.1.1", "aa:aa:aa:aa:aa:aa"),
        _non_arp_packet(1, 1.0),
        _arp_packet(2, 2.0, "192.168.1.2", "bb:bb:bb:bb:bb:bb"),
    ]
    obs = extract_arp_observations(packets)
    assert [o.packet_index for o in obs] == [0, 2]


def test_deterministic_output():
    packets = [_arp_packet(0, 0.0, "192.168.1.1", "aa:aa:aa:aa:aa:aa")]
    result_a = extract_arp_observations(packets)
    result_b = extract_arp_observations(packets)
    assert [o.model_dump() for o in result_a] == [o.model_dump() for o in result_b]
