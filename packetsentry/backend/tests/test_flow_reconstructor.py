"""
Tests for app.flows.flow_reconstructor.

Every test constructs Packet objects directly (not via Scapy) and
asserts actual Flow field values.
"""
from app.flows.flow_reconstructor import reconstruct_flows
from app.normalization.packet_model import (
    DnsInfo,
    DnsQuestion,
    IPv4Info,
    IPv6Info,
    NetworkProtocol,
    Packet,
    TcpFlags,
    TcpInfo,
    TransportProtocol,
    UdpInfo,
)
from app.normalization.result import NormalizationResult

CLIENT_IP = "192.168.1.10"
SERVER_IP = "10.0.0.20"
CLIENT_PORT = 50000
SERVER_PORT = 443


def _tcp_packet(index, ts, src_ip, src_port, dst_ip, dst_port, flags=None, length=60):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=length,
        network_protocol=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        ipv4=IPv4Info(src_ip=src_ip, dst_ip=dst_ip),
        tcp=TcpInfo(src_port=src_port, dst_port=dst_port, flags=flags or TcpFlags()),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
    )


def _udp_packet(index, ts, src_ip, src_port, dst_ip, dst_port, length=50):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=length,
        network_protocol=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.UDP,
        ipv4=IPv4Info(src_ip=src_ip, dst_ip=dst_ip),
        udp=UdpInfo(src_port=src_port, dst_port=dst_port),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
    )


def _icmp_packet(index, ts, src_ip, dst_ip, length=40):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=length,
        network_protocol=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.ICMP,
        ipv4=IPv4Info(src_ip=src_ip, dst_ip=dst_ip),
        src_ip=src_ip,
        dst_ip=dst_ip,
    )


def _ipv6_tcp_packet(index, ts, src_ip, src_port, dst_ip, dst_port, length=60):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=length,
        network_protocol=NetworkProtocol.IPV6,
        transport_protocol=TransportProtocol.TCP,
        ipv6=IPv6Info(src_ip=src_ip, dst_ip=dst_ip),
        tcp=TcpInfo(src_port=src_port, dst_port=dst_port, flags=TcpFlags()),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
    )


def _ok(packet):
    return NormalizationResult(success=True, packet_index=packet.packet_index, packet=packet)


# 1. One packet creates one flow.
def test_single_packet_creates_one_flow():
    pkt = _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT)
    flows = list(reconstruct_flows([_ok(pkt)]))
    assert len(flows) == 1


# 2. Forward + reverse packets produce ONE bidirectional flow.
def test_forward_and_reverse_packets_produce_one_flow():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(1, 100.5, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
        _tcp_packet(2, 101.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 1


# 3 & 4. Multiple forward/reverse packets aggregate; 7,8. counts correct.
def test_forward_and_reverse_packet_counts_are_correct():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(1, 100.1, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(2, 100.2, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
    ]
    flow = list(reconstruct_flows([_ok(p) for p in packets]))[0]
    assert flow.forward_packet_count == 2
    assert flow.reverse_packet_count == 1
    assert flow.total_packet_count == 3


# 5, 6, 9, 10. Total/forward/reverse byte counts correct.
def test_byte_counts_are_correct():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, length=60),
        _tcp_packet(1, 100.1, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, length=40),
        _tcp_packet(2, 100.2, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT, length=1500),
    ]
    flow = list(reconstruct_flows([_ok(p) for p in packets]))[0]
    assert flow.forward_byte_count == 100
    assert flow.reverse_byte_count == 1500
    assert flow.total_byte_count == 1600


# 11, 12, 13. Timestamps and duration.
def test_start_end_time_and_duration_are_correct():
    packets = [
        _tcp_packet(0, 105.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(1, 100.0, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
        _tcp_packet(2, 110.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
    ]
    flow = list(reconstruct_flows([_ok(p) for p in packets]))[0]
    assert flow.start_time == 100.0
    assert flow.end_time == 110.0
    assert flow.duration_seconds == 10.0


# 14. Single packet duration equals zero.
def test_single_packet_duration_is_zero():
    pkt = _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT)
    flow = list(reconstruct_flows([_ok(pkt)]))[0]
    assert flow.duration_seconds == 0.0


# 15. Different destination ports produce different flows.
def test_different_destination_ports_produce_different_flows():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, 443),
        _tcp_packet(1, 100.1, CLIENT_IP, CLIENT_PORT, SERVER_IP, 8443),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 2


# 16. TCP and UDP remain separate flows.
def test_tcp_and_udp_are_separate_flows_even_with_identical_endpoints():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _udp_packet(1, 100.1, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 2
    protocols = {f.transport_protocol for f in flows}
    assert protocols == {TransportProtocol.TCP, TransportProtocol.UDP}


# 17. IPv4 works.
def test_ipv4_flow_has_correct_ip_version_and_endpoints():
    pkt = _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT)
    flow = list(reconstruct_flows([_ok(pkt)]))[0]
    assert flow.ip_version == NetworkProtocol.IPV4
    ips = {flow.endpoint_a.ip, flow.endpoint_b.ip}
    assert ips == {CLIENT_IP, SERVER_IP}


# 18. IPv6 works.
def test_ipv6_flow_reconstructs_correctly():
    packets = [
        _ipv6_tcp_packet(0, 100.0, "2001:db8::1", 51000, "2001:db8::2", 443),
        _ipv6_tcp_packet(1, 100.1, "2001:db8::2", 443, "2001:db8::1", 51000),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 1
    flow = flows[0]
    assert flow.ip_version == NetworkProtocol.IPV6
    assert flow.total_packet_count == 2


# 19. TCP flag summary is correct.
def test_tcp_flag_summary_is_correct():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, flags=TcpFlags(syn=True)),
        _tcp_packet(1, 100.1, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT, flags=TcpFlags(syn=True, ack=True)),
        _tcp_packet(2, 100.2, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, flags=TcpFlags(ack=True)),
        _tcp_packet(3, 100.3, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, flags=TcpFlags(fin=True, ack=True)),
    ]
    flow = list(reconstruct_flows([_ok(p) for p in packets]))[0]
    assert flow.tcp_flags.saw_syn is True
    assert flow.tcp_flags.saw_syn_ack is True
    assert flow.tcp_flags.saw_ack is True
    assert flow.tcp_flags.saw_fin is True
    assert flow.tcp_flags.saw_rst is False


# 20. Flow key is deterministic.
def test_flow_key_is_deterministic_regardless_of_first_packet_direction():
    forward_first = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
    ]
    reverse_first = [
        _tcp_packet(0, 100.0, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
    ]
    key_a = list(reconstruct_flows([_ok(p) for p in forward_first]))[0].flow_key
    key_b = list(reconstruct_flows([_ok(p) for p in reverse_first]))[0].flow_key
    assert key_a == key_b


# 21. Same bidirectional conversation does not create duplicate flows.
def test_bidirectional_conversation_does_not_duplicate():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(1, 100.1, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
        _tcp_packet(2, 100.2, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
        _tcp_packet(3, 100.3, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 1
    assert flows[0].total_packet_count == 4


# 22. Independent conversations remain independent.
def test_independent_conversations_remain_independent():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(1, 100.1, "192.168.1.99", 60000, "10.0.0.99", 22),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 2


# 23. Packet indices/references are preserved.
def test_packet_indices_are_preserved_in_order():
    packets = [
        _tcp_packet(5, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
        _tcp_packet(9, 100.1, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT),
        _tcp_packet(12, 100.2, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT),
    ]
    flow = list(reconstruct_flows([_ok(p) for p in packets]))[0]
    assert flow.packet_indices == [5, 9, 12]


# 24. Empty normalized stream produces zero flows.
def test_empty_stream_produces_zero_flows():
    flows = list(reconstruct_flows([]))
    assert flows == []


# 25. Streaming: input is consumed lazily (a generator), not materialized.
def test_reconstruct_flows_consumes_a_generator_without_requiring_a_list():
    def result_generator():
        yield _ok(_tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT))
        yield _ok(_tcp_packet(1, 100.1, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT))

    flows = list(reconstruct_flows(result_generator()))
    assert len(flows) == 1
    assert flows[0].total_packet_count == 2


# 26. Normalization warnings/failures do not crash flow reconstruction.
def test_normalization_warnings_are_skipped_without_crashing():
    from app.normalization.result import NormalizationWarning, NormalizationWarningCode

    warning_result = NormalizationResult(
        success=False,
        packet_index=1,
        warning=NormalizationWarning(
            packet_index=1, code=NormalizationWarningCode.MALFORMED_PACKET, reason="test"
        ),
    )
    good_packet = _tcp_packet(0, 100.0, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT)

    flows = list(reconstruct_flows([_ok(good_packet), warning_result]))
    assert len(flows) == 1
    assert flows[0].total_packet_count == 1


# Additional: ICMP flow (no ports) and ARP exclusion.
def test_icmp_flow_reconstructs_with_no_ports():
    packets = [
        _icmp_packet(0, 100.0, CLIENT_IP, SERVER_IP),
        _icmp_packet(1, 100.1, SERVER_IP, CLIENT_IP),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 1
    flow = flows[0]
    assert flow.transport_protocol == TransportProtocol.ICMP
    assert flow.endpoint_a.port is None
    assert flow.endpoint_b.port is None
    assert flow.total_packet_count == 2


def test_arp_packets_are_excluded_from_flow_reconstruction():
    from app.normalization.packet_model import ArpInfo

    arp_packet = Packet(
        packet_index=0,
        timestamp=100.0,
        packet_length=42,
        network_protocol=NetworkProtocol.ARP,
        transport_protocol=TransportProtocol.NONE,
        arp=ArpInfo(operation=1, sender_ip=CLIENT_IP, target_ip=SERVER_IP),
    )
    flows = list(reconstruct_flows([_ok(arp_packet)]))
    assert flows == []


def test_same_endpoints_different_ports_are_independent_flows():
    packets = [
        _tcp_packet(0, 100.0, CLIENT_IP, 40000, SERVER_IP, 443),
        _tcp_packet(1, 100.1, CLIENT_IP, 40001, SERVER_IP, 443),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 2


# --- DNS query name aggregation (Stage 8) ---


def _dns_query_packet(index, ts, src_ip, dst_ip, name, src_port=51000, dst_port=53):
    packet = _udp_packet(index, ts, src_ip, src_port, dst_ip, dst_port)
    packet.dns = DnsInfo(
        is_response=False,
        question_count=1,
        answer_count=0,
        questions=[DnsQuestion(name=name)],
    )
    return packet


def _dns_response_packet(index, ts, src_ip, dst_ip, name, src_port=53, dst_port=51000):
    packet = _udp_packet(index, ts, src_ip, src_port, dst_ip, dst_port)
    packet.dns = DnsInfo(
        is_response=True,
        question_count=1,
        answer_count=1,
        questions=[DnsQuestion(name=name)],
        response_code=0,
    )
    return packet


def test_forward_dns_query_names_are_collected_on_the_flow():
    packets = [
        _dns_query_packet(0, 100.0, CLIENT_IP, SERVER_IP, "www.example.com"),
        _dns_query_packet(1, 100.5, CLIENT_IP, SERVER_IP, "mail.example.com"),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 1
    assert flows[0].dns_query_names == ["www.example.com", "mail.example.com"]


def test_dns_responses_are_not_collected_as_query_names():
    packets = [
        _dns_query_packet(0, 100.0, CLIENT_IP, SERVER_IP, "www.example.com"),
        _dns_response_packet(1, 100.1, SERVER_IP, CLIENT_IP, "www.example.com"),
    ]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert len(flows) == 1
    # Only the forward-direction query name, never the reverse response.
    assert flows[0].dns_query_names == ["www.example.com"]


def test_non_dns_flow_has_empty_dns_query_names():
    packets = [_tcp_packet(0, 100.0, CLIENT_IP, 40000, SERVER_IP, 443)]
    flows = list(reconstruct_flows([_ok(p) for p in packets]))
    assert flows[0].dns_query_names == []