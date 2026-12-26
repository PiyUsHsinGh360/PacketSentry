"""Tests for app.features.flow_features.extract_flow_features."""
from app.features.flow_features import extract_flow_features
from app.flows.flow_model import Endpoint, Flow, TcpFlagSummary
from app.normalization.packet_model import NetworkProtocol, TransportProtocol

CLIENT = Endpoint(ip="192.168.1.10", port=50000)
SERVER = Endpoint(ip="10.0.0.20", port=443)


def _flow(**overrides):
    defaults = dict(
        flow_key="IPV4|TCP|10.0.0.20:443|192.168.1.10:50000",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        endpoint_a=SERVER,
        endpoint_b=CLIENT,
        forward_endpoint=CLIENT,
        reverse_endpoint=SERVER,
        start_time=100.0,
        end_time=110.0,
        duration_seconds=10.0,
        total_packet_count=4,
        total_byte_count=400,
        forward_packet_count=3,
        forward_byte_count=300,
        reverse_packet_count=1,
        reverse_byte_count=100,
        tcp_flags=TcpFlagSummary(saw_syn=True, saw_ack=True),
        packet_indices=[0, 1, 2, 3],
        packet_timestamps=[100.0, 102.0, 106.0, 110.0],
    )
    defaults.update(overrides)
    return Flow(**defaults)


def test_basic_fields_pass_through_correctly():
    f = extract_flow_features(_flow())
    assert f.src_ip == CLIENT.ip
    assert f.dst_ip == SERVER.ip
    assert f.src_port == CLIENT.port
    assert f.dst_port == SERVER.port
    assert f.total_packet_count == 4
    assert f.total_byte_count == 400
    assert f.forward_packet_count == 3
    assert f.reverse_packet_count == 1
    assert f.forward_byte_count == 300
    assert f.reverse_byte_count == 100
    assert f.duration_seconds == 10.0


def test_directional_ratios_are_correct():
    f = extract_flow_features(_flow())
    assert f.forward_reverse_packet_ratio == 3.0
    assert f.forward_reverse_byte_ratio == 3.0


def test_bytes_per_packet_is_correct():
    f = extract_flow_features(_flow())
    assert f.bytes_per_packet == 100.0


def test_packets_and_bytes_per_second_are_correct():
    f = extract_flow_features(_flow())
    assert f.packets_per_second == 0.4  # 4 packets / 10s
    assert f.bytes_per_second == 40.0  # 400 bytes / 10s


def test_zero_duration_flow_has_none_rate_features():
    f = extract_flow_features(_flow(duration_seconds=0.0, end_time=100.0))
    assert f.packets_per_second is None
    assert f.bytes_per_second is None


def test_zero_reverse_packets_gives_none_ratio_not_infinity():
    f = extract_flow_features(_flow(reverse_packet_count=0, reverse_byte_count=0))
    assert f.forward_reverse_packet_ratio is None
    assert f.forward_reverse_byte_ratio is None


def test_single_packet_flow_has_zero_byte_and_no_inter_arrival():
    f = extract_flow_features(
        _flow(
            total_packet_count=1,
            total_byte_count=60,
            forward_packet_count=1,
            forward_byte_count=60,
            reverse_packet_count=0,
            reverse_byte_count=0,
            duration_seconds=0.0,
            end_time=100.0,
            packet_indices=[0],
            packet_timestamps=[100.0],
        )
    )
    assert f.total_packet_count == 1
    assert f.bytes_per_packet == 60.0
    assert f.inter_arrival_mean_seconds is None
    assert f.inter_arrival_stddev_seconds is None


def test_tcp_flags_pass_through():
    f = extract_flow_features(_flow())
    assert f.tcp_flags.saw_syn is True
    assert f.tcp_flags.saw_ack is True
    assert f.tcp_flags.saw_fin is False


def test_inter_arrival_statistics_are_correct():
    # timestamps 100, 102, 106, 110 -> deltas 2, 4, 4
    f = extract_flow_features(_flow())
    assert f.inter_arrival_mean_seconds == (2 + 4 + 4) / 3
    assert f.inter_arrival_min_seconds == 2.0
    assert f.inter_arrival_max_seconds == 4.0
    assert f.inter_arrival_median_seconds == 4.0
    assert round(f.inter_arrival_stddev_seconds, 6) == round(
        (( (2 - 10/3)**2 + (4 - 10/3)**2 + (4 - 10/3)**2 ) / 3) ** 0.5, 6
    )


def test_inter_arrival_handles_out_of_order_timestamps():
    # Stored order need not be chronological - stats must still be
    # computed on the sorted sequence.
    f = extract_flow_features(_flow(packet_timestamps=[106.0, 100.0, 110.0, 102.0]))
    assert f.inter_arrival_min_seconds == 2.0
    assert f.inter_arrival_max_seconds == 4.0


# --- DNS pass-through (Stage 8) ---


def test_dns_query_names_pass_through_unchanged():
    f = extract_flow_features(_flow(dns_query_names=["a.example.com", "b.example.com"]))
    assert f.dns_query_names == ["a.example.com", "b.example.com"]
    assert f.dns_query_count == 2


def test_non_dns_flow_has_zero_dns_query_count():
    f = extract_flow_features(_flow())
    assert f.dns_query_names == []
    assert f.dns_query_count == 0