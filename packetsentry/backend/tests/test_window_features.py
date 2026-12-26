"""Tests for app.features.window_features.extract_window_features."""
from app.features.window_features import extract_window_features
from app.flows.flow_model import Endpoint, Flow
from app.normalization.packet_model import NetworkProtocol, TransportProtocol


def _flow(start, src_ip="192.168.1.10", src_port=40000, dst_ip="10.0.0.20", dst_port=443, packets=2, byts=200):
    return Flow(
        flow_key=f"IPV4|TCP|{src_ip}:{src_port}|{dst_ip}:{dst_port}|{start}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        endpoint_a=Endpoint(ip=src_ip, port=src_port),
        endpoint_b=Endpoint(ip=dst_ip, port=dst_port),
        forward_endpoint=Endpoint(ip=src_ip, port=src_port),
        reverse_endpoint=Endpoint(ip=dst_ip, port=dst_port),
        start_time=start,
        end_time=start + 1.0,
        duration_seconds=1.0,
        total_packet_count=packets,
        total_byte_count=byts,
        forward_packet_count=packets,
        forward_byte_count=byts,
        reverse_packet_count=0,
        reverse_byte_count=0,
    )


def test_empty_flow_list_produces_empty_window_list():
    assert extract_window_features([], window_seconds=60.0) == []


def test_single_flow_produces_one_window():
    windows = extract_window_features([_flow(100.0)], window_seconds=60.0)
    assert len(windows) == 1
    assert windows[0].flow_count == 1
    assert windows[0].window_index == 0
    assert windows[0].window_start == 100.0
    assert windows[0].window_end == 160.0


def test_flows_within_same_window_aggregate():
    flows = [_flow(100.0), _flow(110.0), _flow(150.0)]
    windows = extract_window_features(flows, window_seconds=60.0)
    assert len(windows) == 1
    assert windows[0].flow_count == 3
    assert windows[0].packet_count == 6
    assert windows[0].byte_count == 600


def test_flows_across_multiple_windows_are_separated():
    flows = [_flow(100.0), _flow(165.0)]  # 65s apart, window=60s -> different windows
    windows = extract_window_features(flows, window_seconds=60.0)
    assert len(windows) == 2
    assert windows[0].window_index == 0
    assert windows[1].window_index == 1
    assert windows[0].flow_count == 1
    assert windows[1].flow_count == 1


def test_window_boundaries_are_deterministic_regardless_of_flow_order():
    forward_order = [_flow(100.0), _flow(165.0), _flow(230.0)]
    reverse_order = list(reversed(forward_order))

    windows_a = extract_window_features(forward_order, window_seconds=60.0)
    windows_b = extract_window_features(reverse_order, window_seconds=60.0)

    boundaries_a = [(w.window_index, w.window_start, w.window_end) for w in windows_a]
    boundaries_b = [(w.window_index, w.window_start, w.window_end) for w in windows_b]
    assert boundaries_a == boundaries_b


def test_unique_destination_ips_and_ports_per_window():
    flows = [
        _flow(100.0, dst_ip="10.0.0.1", dst_port=443),
        _flow(105.0, dst_ip="10.0.0.2", dst_port=8443),
        _flow(110.0, dst_ip="10.0.0.1", dst_port=443),  # duplicate ip+port
    ]
    windows = extract_window_features(flows, window_seconds=60.0)
    assert len(windows) == 1
    assert windows[0].unique_destination_ips == 2
    assert windows[0].unique_destination_ports == 2


def test_default_window_seconds_comes_from_settings_when_not_specified():
    # Should not raise, and should produce exactly one window for a
    # single flow regardless of the configured default width.
    windows = extract_window_features([_flow(100.0)])
    assert len(windows) == 1
