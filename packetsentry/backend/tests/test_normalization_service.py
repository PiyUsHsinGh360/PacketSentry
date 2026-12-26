"""
Tests for app.normalization.service.

Every test constructs a deterministic synthetic Scapy packet and
verifies actual normalized field values - never just "is not None".
"""
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from app.normalization.packet_model import NetworkProtocol, TransportProtocol
from app.normalization.result import NormalizationWarningCode
from app.normalization.service import normalize_packet, normalize_stream

SRC_MAC = "02:00:00:00:00:01"
DST_MAC = "02:00:00:00:00:02"
SRC_IP = "192.168.1.10"
DST_IP = "192.168.1.20"


def _with_time(pkt, t=1_700_000_000.0):
    pkt.time = t
    return pkt


# --- Ethernet + IPv4 + TCP ---


def test_ethernet_ipv4_tcp_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP, ttl=64)
        / TCP(sport=51000, dport=443, seq=1000, ack=0, window=8192, flags="S")
    )
    result = normalize_packet(pkt, packet_index=0)

    assert result.success is True
    p = result.packet
    assert p.packet_index == 0
    assert p.timestamp == 1_700_000_000.0
    assert p.network_protocol == NetworkProtocol.IPV4
    assert p.transport_protocol == TransportProtocol.TCP

    assert p.ethernet.src_mac == SRC_MAC
    assert p.ethernet.dst_mac == DST_MAC

    assert p.ipv4.src_ip == SRC_IP
    assert p.ipv4.dst_ip == DST_IP
    assert p.ipv4.ttl == 64

    assert p.tcp.src_port == 51000
    assert p.tcp.dst_port == 443
    assert p.tcp.seq == 1000
    assert p.tcp.window == 8192
    assert p.tcp.flags.syn is True
    assert p.tcp.flags.ack is False

    assert p.src_ip == SRC_IP
    assert p.dst_ip == DST_IP
    assert p.src_port == 51000
    assert p.dst_port == 443

    # Layers not present on this packet must be None, not fabricated.
    assert p.ipv6 is None
    assert p.udp is None
    assert p.icmp is None
    assert p.arp is None


# --- Ethernet + IPv4 + UDP ---


def test_ethernet_ipv4_udp_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP)
        / UDP(sport=53000, dport=53)
    )
    result = normalize_packet(pkt, packet_index=1)

    assert result.success is True
    p = result.packet
    assert p.transport_protocol == TransportProtocol.UDP
    assert p.udp.src_port == 53000
    assert p.udp.dst_port == 53
    assert p.tcp is None
    assert p.src_port == 53000
    assert p.dst_port == 53


# --- IPv4 + ICMP ---


def test_ipv4_icmp_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP)
        / ICMP(type=8, code=0)
    )
    result = normalize_packet(pkt, packet_index=2)

    assert result.success is True
    p = result.packet
    assert p.transport_protocol == TransportProtocol.ICMP
    assert p.icmp.type == 8
    assert p.icmp.code == 0
    assert p.tcp is None
    assert p.udp is None


# --- Ethernet + IPv6 (no transport layer) ---


def test_ethernet_ipv6_only_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=64)
    )
    result = normalize_packet(pkt, packet_index=3)

    assert result.success is True
    p = result.packet
    assert p.network_protocol == NetworkProtocol.IPV6
    assert p.ipv6.src_ip == "2001:db8::1"
    assert p.ipv6.dst_ip == "2001:db8::2"
    assert p.ipv6.hop_limit == 64
    assert p.ipv4 is None
    assert p.src_ip == "2001:db8::1"
    assert p.dst_ip == "2001:db8::2"


# --- IPv6 + TCP ---


def test_ipv6_tcp_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=51000, dport=443, flags="A")
    )
    result = normalize_packet(pkt, packet_index=4)

    assert result.success is True
    p = result.packet
    assert p.network_protocol == NetworkProtocol.IPV6
    assert p.transport_protocol == TransportProtocol.TCP
    assert p.tcp.dst_port == 443
    assert p.tcp.flags.ack is True
    assert p.src_ip == "2001:db8::1"
    assert p.dst_ip == "2001:db8::2"


# --- ARP ---


def test_arp_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=SRC_MAC, psrc=SRC_IP, hwdst="00:00:00:00:00:00", pdst=DST_IP)
    )
    result = normalize_packet(pkt, packet_index=5)

    assert result.success is True
    p = result.packet
    assert p.network_protocol == NetworkProtocol.ARP
    assert p.arp.operation == 1
    assert p.arp.sender_mac == SRC_MAC
    assert p.arp.sender_ip == SRC_IP
    assert p.arp.target_ip == DST_IP
    # ARP has no IP-layer transport - src_ip/dst_ip convenience fields
    # stay None since they're only populated from ipv4/ipv6.
    assert p.src_ip is None
    assert p.dst_ip is None


# --- TCP flag combinations ---


def test_tcp_syn_flag():
    pkt = _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / TCP(flags="S"))
    flags = normalize_packet(pkt, 0).packet.tcp.flags
    assert flags.syn and not flags.ack and not flags.fin and not flags.rst


def test_tcp_syn_ack_flags():
    pkt = _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / TCP(flags="SA"))
    flags = normalize_packet(pkt, 0).packet.tcp.flags
    assert flags.syn and flags.ack and not flags.fin and not flags.rst


def test_tcp_fin_ack_flags():
    pkt = _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / TCP(flags="FA"))
    flags = normalize_packet(pkt, 0).packet.tcp.flags
    assert flags.fin and flags.ack and not flags.syn and not flags.rst


def test_tcp_rst_flag():
    pkt = _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / TCP(flags="R"))
    flags = normalize_packet(pkt, 0).packet.tcp.flags
    assert flags.rst and not flags.syn and not flags.ack and not flags.fin


# --- missing / optional layers ---


def test_packet_without_ethernet_layer_has_none_ethernet():
    """A bare IP packet (no Ether layer) must not fabricate Ethernet info."""
    pkt = _with_time(IP(src=SRC_IP, dst=DST_IP) / TCP(dport=80))
    result = normalize_packet(pkt, 0)
    assert result.success is True
    assert result.packet.ethernet is None
    assert result.packet.ipv4 is not None


def test_packet_with_no_recognized_network_layer_has_none_network_fields():
    """An Ethernet frame with no IP/IPv6/ARP payload must not fabricate a network layer."""
    pkt = _with_time(Ether(src=SRC_MAC, dst=DST_MAC))
    result = normalize_packet(pkt, 0)
    assert result.success is True
    p = result.packet
    assert p.ipv4 is None
    assert p.ipv6 is None
    assert p.arp is None
    assert p.network_protocol in (NetworkProtocol.OTHER, NetworkProtocol.NONE)
    assert p.src_ip is None
    assert p.dst_ip is None


# --- timestamp preservation ---


def test_timestamp_is_preserved_exactly():
    pkt = _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP), t=1_700_000_123.456789)
    result = normalize_packet(pkt, 0)
    assert result.packet.timestamp == 1_700_000_123.456789


# --- packet index / determinism ---


def test_packet_index_is_set_from_argument_not_inferred():
    pkt = _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP))
    result = normalize_packet(pkt, packet_index=42)
    assert result.packet_index == 42
    assert result.packet.packet_index == 42


def test_normalization_is_deterministic_for_identical_input():
    def build():
        return _with_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src=SRC_IP, dst=DST_IP)
            / TCP(sport=1234, dport=80, flags="S")
        )

    result_a = normalize_packet(build(), 0)
    result_b = normalize_packet(build(), 0)
    assert result_a.packet.model_dump() == result_b.packet.model_dump()


# --- multiple packets via normalize_stream ---


def test_normalize_stream_yields_independent_sequential_results():
    packets = [
        _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / TCP(dport=80), t=100.0),
        _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / UDP(dport=53), t=101.0),
        _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP) / ICMP(), t=102.0),
    ]
    results = list(normalize_stream(packets))

    assert [r.packet_index for r in results] == [0, 1, 2]
    assert results[0].packet.transport_protocol == TransportProtocol.TCP
    assert results[1].packet.transport_protocol == TransportProtocol.UDP
    assert results[2].packet.transport_protocol == TransportProtocol.ICMP


def test_normalize_stream_respects_start_index():
    packets = [_with_time(Ether() / IP(src=SRC_IP, dst=DST_IP))]
    results = list(normalize_stream(packets, start_index=10))
    assert results[0].packet_index == 10


def test_normalize_stream_is_a_generator_not_a_preloaded_list():
    """Streaming-compatible: iterating normalize_stream must not require materializing input."""
    import types

    def packet_generator():
        yield _with_time(Ether() / IP(src=SRC_IP, dst=DST_IP))

    result = normalize_stream(packet_generator())
    assert isinstance(result, types.GeneratorType)


# --- malformed packet handling ---


def test_malformed_packet_produces_warning_not_crash():
    """
    Simulate a packet whose `.time` field cannot be converted to
    float (a realistic malformed-capture scenario) and confirm
    normalize_packet returns a structured warning instead of raising.
    """
    pkt = Ether() / IP(src=SRC_IP, dst=DST_IP)
    pkt.time = "not-a-valid-timestamp"  # deliberately malformed

    result = normalize_packet(pkt, packet_index=7)

    assert result.success is False
    assert result.packet is None
    assert result.warning is not None
    assert result.warning.packet_index == 7
    assert result.warning.code == NormalizationWarningCode.MALFORMED_PACKET


# --- DNS (Stage 8) ---


def test_dns_query_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP)
        / UDP(sport=51000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="www.example.com"))
    )
    result = normalize_packet(pkt, packet_index=0)

    assert result.success is True
    p = result.packet
    assert p.dns is not None
    assert p.dns.is_response is False
    assert p.dns.question_count == 1
    assert p.dns.answer_count == 0
    assert len(p.dns.questions) == 1
    assert p.dns.questions[0].name == "www.example.com"
    assert p.dns.questions[0].qtype == 1  # A record
    assert p.dns.response_code is None


def test_dns_response_normalizes_correctly():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=DST_IP, dst=SRC_IP)
        / UDP(sport=53, dport=51000)
        / DNS(
            qr=1,
            rcode=0,
            qd=DNSQR(qname="www.example.com"),
            an=DNSRR(rrname="www.example.com", rdata="93.184.216.34"),
        )
    )
    result = normalize_packet(pkt, packet_index=1)

    assert result.success is True
    p = result.packet
    assert p.dns is not None
    assert p.dns.is_response is True
    assert p.dns.answer_count == 1
    assert p.dns.response_code == 0
    assert p.dns.questions[0].name == "www.example.com"


def test_non_dns_udp_traffic_has_no_dns_info():
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC) / IP(src=SRC_IP, dst=DST_IP) / UDP(sport=51000, dport=5353)
    )
    result = normalize_packet(pkt, packet_index=2)

    assert result.success is True
    assert result.packet.dns is None


def test_dns_over_tcp_is_not_extracted():
    """Documented Stage 8 limitation: DNS-over-TCP is out of scope."""
    pkt = _with_time(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP)
        / TCP(sport=51000, dport=53, flags="PA")
    )
    result = normalize_packet(pkt, packet_index=3)

    assert result.success is True
    assert result.packet.dns is None