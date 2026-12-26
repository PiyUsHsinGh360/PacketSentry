"""Tests for app.features.host_features.extract_host_features."""
from app.features.host_features import extract_host_features
from app.flows.flow_model import Endpoint, Flow
from app.normalization.packet_model import NetworkProtocol, TransportProtocol

SCANNER = "192.168.1.50"


def _tcp_flow(src_ip, src_port, dst_ip, dst_port, start=100.0, end=101.0, packets=2, byts=200):
    return Flow(
        flow_key=f"IPV4|TCP|{src_ip}:{src_port}|{dst_ip}:{dst_port}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        endpoint_a=Endpoint(ip=src_ip, port=src_port),
        endpoint_b=Endpoint(ip=dst_ip, port=dst_port),
        forward_endpoint=Endpoint(ip=src_ip, port=src_port),
        reverse_endpoint=Endpoint(ip=dst_ip, port=dst_port),
        start_time=start,
        end_time=end,
        duration_seconds=end - start,
        total_packet_count=packets,
        total_byte_count=byts,
        forward_packet_count=packets,
        forward_byte_count=byts,
        reverse_packet_count=0,
        reverse_byte_count=0,
    )


def test_total_flows_and_unique_destinations_for_scanning_host():
    flows = [
        _tcp_flow(SCANNER, 40000 + i, "10.0.0.5", 1000 + i, start=100.0 + i, end=100.5 + i)
        for i in range(5)
    ]
    hosts = extract_host_features(flows)
    scanner = hosts[SCANNER]
    assert scanner.total_flows == 5
    assert scanner.unique_destination_ips == 1
    assert scanner.unique_destination_ports == 5


def test_unique_destination_ips_across_multiple_targets():
    flows = [
        _tcp_flow(SCANNER, 40000, "10.0.0.1", 443, start=100.0),
        _tcp_flow(SCANNER, 40001, "10.0.0.2", 443, start=101.0),
        _tcp_flow(SCANNER, 40002, "10.0.0.3", 443, start=102.0),
    ]
    hosts = extract_host_features(flows)
    assert hosts[SCANNER].unique_destination_ips == 3
    assert hosts[SCANNER].unique_destination_ports == 1  # all to port 443


def test_protocol_counts_are_correct():
    from app.flows.flow_model import Flow as FlowModel

    udp_flow = FlowModel(
        flow_key="k",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.UDP,
        endpoint_a=Endpoint(ip=SCANNER, port=53000),
        endpoint_b=Endpoint(ip="10.0.0.9", port=53),
        forward_endpoint=Endpoint(ip=SCANNER, port=53000),
        reverse_endpoint=Endpoint(ip="10.0.0.9", port=53),
        start_time=100.0,
        end_time=100.1,
        duration_seconds=0.1,
        total_packet_count=1,
        total_byte_count=50,
        forward_packet_count=1,
        forward_byte_count=50,
        reverse_packet_count=0,
        reverse_byte_count=0,
    )
    tcp_flow = _tcp_flow(SCANNER, 40000, "10.0.0.5", 443)
    hosts = extract_host_features([tcp_flow, udp_flow])
    assert hosts[SCANNER].tcp_flow_count == 1
    assert hosts[SCANNER].udp_flow_count == 1
    assert hosts[SCANNER].icmp_flow_count == 0


def test_total_packets_and_bytes_are_summed():
    flows = [
        _tcp_flow(SCANNER, 40000, "10.0.0.1", 443, packets=3, byts=300),
        _tcp_flow(SCANNER, 40001, "10.0.0.2", 443, packets=2, byts=200),
    ]
    hosts = extract_host_features(flows)
    assert hosts[SCANNER].total_packet_count == 5
    assert hosts[SCANNER].total_byte_count == 500


def test_first_seen_and_last_seen_are_correct():
    flows = [
        _tcp_flow(SCANNER, 40000, "10.0.0.1", 443, start=105.0, end=106.0),
        _tcp_flow(SCANNER, 40001, "10.0.0.2", 443, start=100.0, end=101.0),
        _tcp_flow(SCANNER, 40002, "10.0.0.3", 443, start=110.0, end=120.0),
    ]
    hosts = extract_host_features(flows)
    assert hosts[SCANNER].first_seen == 100.0
    assert hosts[SCANNER].last_seen == 120.0


def test_outbound_and_inbound_flow_counts_for_both_sides():
    flow = _tcp_flow(SCANNER, 40000, "10.0.0.5", 443)
    hosts = extract_host_features([flow])
    assert hosts[SCANNER].outbound_flow_count == 1
    assert hosts[SCANNER].inbound_flow_count == 0
    assert hosts["10.0.0.5"].outbound_flow_count == 0
    assert hosts["10.0.0.5"].inbound_flow_count == 1


def test_empty_flow_list_produces_empty_host_dict():
    assert extract_host_features([]) == {}


def test_host_features_consumes_a_generator():
    def flow_generator():
        yield _tcp_flow(SCANNER, 40000, "10.0.0.1", 443)

    hosts = extract_host_features(flow_generator())
    assert SCANNER in hosts
