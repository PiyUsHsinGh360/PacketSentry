"""
Normalization service.

Converts raw Scapy packet objects into PacketSentry's canonical,
framework-independent Packet model (packet_model.py). This is the
second and last place in PacketSentry that imports Scapy directly -
ingestion owns file I/O and streaming (app/ingestion/), normalization
owns interpreting packet content. Nothing beyond this module should
need to know Scapy exists.

Stage 8 adds DNS message extraction (UDP port 53 only - see
`_extract_dns`) alongside the existing Ethernet/IPv4/IPv6/TCP/UDP/
ICMP/ARP extraction - same pattern, same "None if not present, never
fabricated" rule.

Missing layers are represented as None, never fabricated. Individual
malformed packets produce a NormalizationResult with a warning rather
than raising - one bad packet never aborts the whole capture.
"""
from __future__ import annotations

from typing import Iterable, Iterator, Optional

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet as ScapyPacket

from app.normalization.packet_model import (
    ArpInfo,
    DnsInfo,
    DnsQuestion,
    EthernetInfo,
    IcmpInfo,
    IPv4Info,
    IPv6Info,
    NetworkProtocol,
    Packet,
    TcpFlags,
    TcpInfo,
    TransportProtocol,
    UdpInfo,
)
from app.normalization.result import (
    NormalizationResult,
    NormalizationWarning,
    NormalizationWarningCode,
)

# ICMPv6's next-header protocol number (IANA), used to recognize
# ICMPv6 traffic even where Scapy did not resolve a specific ICMPv6
# subtype class we explicitly check for below.
_ICMPV6_NEXT_HEADER = 58


def _safe_int(value) -> Optional[int]:
    """
    Explicitly coerce a Scapy field value to a plain int, or None if
    the value itself is None. Scapy field values are not always
    already a literal `int` at attribute-access time (e.g. FlagsField
    values, or fields whose default is a Volatile/Random object that
    hasn't been resolved yet) - calling int() forces genuine coercion
    rather than relying on Pydantic to guess how to handle whatever
    object type Scapy handed back.
    """
    if value is None:
        return None
    return int(value)


def _flags_bitmask(flags_field) -> int:
    """
    Coerce a Scapy FlagsField value to a plain integer bitmask.

    Earlier code used the `'S' in pkt.flags` membership idiom, which
    depends on Scapy's FlagValue implementing `__contains__` - this
    turned out to be unreliable (raised for some packets depending on
    how the flags value was represented internally), and because it
    was caught by normalize_packet's exception handling, valid packets
    were silently turned into warnings instead of normalized packets.
    Converting to a plain int and doing our own bitwise math is
    protocol-standard and has no dependency on Scapy's wrapper type.
    """
    if flags_field is None:
        return 0
    return int(flags_field)


def _extract_ethernet(pkt: ScapyPacket) -> Optional[EthernetInfo]:
    eth = pkt.getlayer(Ether)
    if eth is None:
        return None
    return EthernetInfo(
        src_mac=str(eth.src), dst_mac=str(eth.dst), ethertype=_safe_int(eth.type)
    )


# IPv4 flags field bit values (RFC 791): bit 0 = reserved/evil, bit 1
# = Don't Fragment, bit 2 = More Fragments.
_IPV4_FLAG_DONT_FRAGMENT = 0x2
_IPV4_FLAG_MORE_FRAGMENTS = 0x1


def _extract_ipv4(pkt: ScapyPacket) -> Optional[IPv4Info]:
    ip = pkt.getlayer(IP)
    if ip is None:
        return None
    flags_int = _flags_bitmask(ip.flags)
    return IPv4Info(
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        ttl=_safe_int(ip.ttl),
        protocol_number=_safe_int(ip.proto),
        identification=_safe_int(ip.id),
        fragment_offset=_safe_int(ip.frag),
        more_fragments=bool(flags_int & _IPV4_FLAG_MORE_FRAGMENTS),
        dont_fragment=bool(flags_int & _IPV4_FLAG_DONT_FRAGMENT),
    )


def _extract_ipv6(pkt: ScapyPacket) -> Optional[IPv6Info]:
    ip6 = pkt.getlayer(IPv6)
    if ip6 is None:
        return None
    return IPv6Info(
        src_ip=str(ip6.src),
        dst_ip=str(ip6.dst),
        next_header=_safe_int(ip6.nh),
        hop_limit=_safe_int(ip6.hlim),
    )


# TCP flags byte layout (RFC 793 + RFC 3168 ECN bits) - standard and
# independent of Scapy's internal FlagValue representation.
_TCP_FLAG_FIN = 0x01
_TCP_FLAG_SYN = 0x02
_TCP_FLAG_RST = 0x04
_TCP_FLAG_PSH = 0x08
_TCP_FLAG_ACK = 0x10
_TCP_FLAG_URG = 0x20
_TCP_FLAG_ECE = 0x40
_TCP_FLAG_CWR = 0x80


def _extract_tcp_flags(raw_flags) -> TcpFlags:
    flags_int = _flags_bitmask(raw_flags)
    return TcpFlags(
        fin=bool(flags_int & _TCP_FLAG_FIN),
        syn=bool(flags_int & _TCP_FLAG_SYN),
        rst=bool(flags_int & _TCP_FLAG_RST),
        psh=bool(flags_int & _TCP_FLAG_PSH),
        ack=bool(flags_int & _TCP_FLAG_ACK),
        urg=bool(flags_int & _TCP_FLAG_URG),
        ece=bool(flags_int & _TCP_FLAG_ECE),
        cwr=bool(flags_int & _TCP_FLAG_CWR),
    )


def _extract_tcp(pkt: ScapyPacket) -> Optional[TcpInfo]:
    tcp = pkt.getlayer(TCP)
    if tcp is None:
        return None
    return TcpInfo(
        src_port=int(tcp.sport),
        dst_port=int(tcp.dport),
        seq=_safe_int(tcp.seq),
        ack=_safe_int(tcp.ack),
        window=_safe_int(tcp.window),
        flags=_extract_tcp_flags(tcp.flags),
    )


def _extract_udp(pkt: ScapyPacket) -> Optional[UdpInfo]:
    udp = pkt.getlayer(UDP)
    if udp is None:
        return None
    return UdpInfo(src_port=int(udp.sport), dst_port=int(udp.dport), length=_safe_int(udp.len))


def _extract_icmp(pkt: ScapyPacket) -> Optional[IcmpInfo]:
    """IPv4 ICMP only. ICMPv6 has many subtype classes and is detected
    at the transport-protocol level via the IPv6 next-header value
    rather than field-by-field extraction here (see docstring above)."""
    icmp = pkt.getlayer(ICMP)
    if icmp is None:
        return None
    return IcmpInfo(type=_safe_int(icmp.type), code=_safe_int(icmp.code))


def _extract_arp(pkt: ScapyPacket) -> Optional[ArpInfo]:
    arp = pkt.getlayer(ARP)
    if arp is None:
        return None
    return ArpInfo(
        operation=_safe_int(arp.op),
        sender_mac=str(arp.hwsrc) if arp.hwsrc is not None else None,
        sender_ip=str(arp.psrc) if arp.psrc is not None else None,
        target_mac=str(arp.hwdst) if arp.hwdst is not None else None,
        target_ip=str(arp.pdst) if arp.pdst is not None else None,
    )


# Standard DNS port (RFC 1035). DNS-over-UDP only in Stage 8 - see
# docs/DECISION_LOG.md for why DNS-over-TCP (which is length-prefixed
# and not directly dissected the same way by Scapy's automatic layer
# binding) is intentionally out of scope for now.
_DNS_PORT = 53


def _decode_dns_name(raw_name) -> Optional[str]:
    """
    Decode one Scapy DNS name field (bytes, e.g. b'www.example.com.')
    to a plain str with the trailing root-label dot stripped. Returns
    None (never a fabricated empty string) if Scapy could not provide
    a usable name.
    """
    if raw_name is None:
        return None
    if isinstance(raw_name, bytes):
        try:
            name = raw_name.decode("utf-8", errors="replace")
        except Exception:  # pragma: no cover - decode() with errors="replace" should not raise
            return None
    else:
        name = str(raw_name)
    return name.rstrip(".")


def _extract_dns(pkt: ScapyPacket, udp: Optional[UdpInfo]) -> Optional[DnsInfo]:
    """
    Extract DNS message metadata for UDP packets on port 53 in either
    direction. Only the first question record's name is retained -
    real-world DNS messages send exactly one question per message in
    the overwhelming majority of cases; capturing additional question
    records is a documented limitation (see docs/DETECTION_CATALOG.md),
    not silently mishandled. Answer record content is never stored
    (see DnsInfo docstring).

    `question_count`/`answer_count` are derived from the length of the
    actual parsed `qd`/`an` PacketListFields, NOT from the DNS header's
    `qdcount`/`ancount` fields. Those header fields are
    FieldLenField-style values computed at build/serialization time -
    on a packet that was constructed programmatically (or one Scapy
    hasn't rebuilt since editing) they can read back as unset/0 even
    though `qd`/`an` are already fully populated lists. Counting the
    parsed records themselves keeps `question_count == len(questions)`
    and stays correct regardless of whether the packet has been
    (re)built.
    """
    if udp is None or (udp.src_port != _DNS_PORT and udp.dst_port != _DNS_PORT):
        return None
    dns = pkt.getlayer(DNS)
    if dns is None:
        return None

    # In current Scapy, DNS.qd/an/ns/ar are PacketListFields - already
    # a plain Python list of parsed records (never a single object or a
    # payload-chained linked list) - default `[]` when absent, but
    # treated defensively as possibly None too.
    question_records = dns.qd or []
    answer_records = dns.an or []

    questions: list[DnsQuestion] = []
    if question_records:
        first_question = question_records[0]
        name = _decode_dns_name(getattr(first_question, "qname", None))
        if name is not None:
            questions.append(
                DnsQuestion(name=name, qtype=_safe_int(getattr(first_question, "qtype", None)))
            )

    is_response = bool(_safe_int(dns.qr))
    return DnsInfo(
        is_response=is_response,
        question_count=len(question_records),
        answer_count=len(answer_records),
        questions=questions,
        response_code=_safe_int(dns.rcode) if is_response else None,
    )


def _determine_network_protocol(
    ipv4: Optional[IPv4Info],
    ipv6: Optional[IPv6Info],
    arp: Optional[ArpInfo],
    ethernet: Optional[EthernetInfo],
) -> NetworkProtocol:
    if ipv4 is not None:
        return NetworkProtocol.IPV4
    if ipv6 is not None:
        return NetworkProtocol.IPV6
    if arp is not None:
        return NetworkProtocol.ARP
    if ethernet is not None:
        # A link layer is present but its payload isn't a network
        # protocol PacketSentry models - genuinely different from "no
        # recognizable header at all".
        return NetworkProtocol.OTHER
    return NetworkProtocol.NONE


def _determine_transport_protocol(
    tcp: Optional[TcpInfo],
    udp: Optional[UdpInfo],
    icmp: Optional[IcmpInfo],
    ipv4: Optional[IPv4Info],
    ipv6: Optional[IPv6Info],
) -> TransportProtocol:
    if tcp is not None:
        return TransportProtocol.TCP
    if udp is not None:
        return TransportProtocol.UDP
    if icmp is not None and ipv4 is not None:
        return TransportProtocol.ICMP
    if ipv6 is not None and ipv6.next_header == _ICMPV6_NEXT_HEADER:
        return TransportProtocol.ICMPV6
    if ipv4 is not None or ipv6 is not None:
        return TransportProtocol.OTHER
    return TransportProtocol.NONE


def normalize_packet(raw_packet: ScapyPacket, packet_index: int) -> NormalizationResult:
    """
    Normalize one raw Scapy packet into a canonical Packet, or a
    structured NormalizationWarning if it cannot be safely normalized.

    Pure function: same input always produces the same output, no
    shared/global state. Deliberately narrow exception handling -
    only field-extraction failures on the packet's own data are
    treated as MALFORMED_PACKET; anything else is a real bug and is
    allowed to propagate rather than being hidden behind a warning.
    """
    timestamp: Optional[float] = None
    try:
        timestamp = float(raw_packet.time)

        ethernet = _extract_ethernet(raw_packet)
        ipv4 = _extract_ipv4(raw_packet)
        ipv6 = _extract_ipv6(raw_packet)
        tcp = _extract_tcp(raw_packet)
        udp = _extract_udp(raw_packet)
        icmp = _extract_icmp(raw_packet)
        arp = _extract_arp(raw_packet)
        dns = _extract_dns(raw_packet, udp)

        network_protocol = _determine_network_protocol(ipv4, ipv6, arp, ethernet)
        transport_protocol = _determine_transport_protocol(tcp, udp, icmp, ipv4, ipv6)

        src_ip = ipv4.src_ip if ipv4 else (ipv6.src_ip if ipv6 else None)
        dst_ip = ipv4.dst_ip if ipv4 else (ipv6.dst_ip if ipv6 else None)
        src_port = tcp.src_port if tcp else (udp.src_port if udp else None)
        dst_port = tcp.dst_port if tcp else (udp.dst_port if udp else None)

        captured_length = len(raw_packet)
        # Scapy's PcapReader sets `.wirelen` from the capture record's
        # on-wire length when the capture format provides it (both
        # pcap and pcapng do); fall back to captured length if it's
        # ever unavailable, rather than fabricating a value.
        wire_len = getattr(raw_packet, "wirelen", None)
        packet_length = int(wire_len) if wire_len else captured_length

        packet = Packet(
            packet_index=packet_index,
            timestamp=timestamp,
            packet_length=packet_length,
            captured_length=captured_length,
            network_protocol=network_protocol,
            transport_protocol=transport_protocol,
            ethernet=ethernet,
            ipv4=ipv4,
            ipv6=ipv6,
            tcp=tcp,
            udp=udp,
            icmp=icmp,
            arp=arp,
            dns=dns,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
        )
        return NormalizationResult(success=True, packet_index=packet_index, packet=packet)

    except (AttributeError, ValueError, TypeError, IndexError) as exc:
        return NormalizationResult(
            success=False,
            packet_index=packet_index,
            warning=NormalizationWarning(
                packet_index=packet_index,
                timestamp=timestamp,
                code=NormalizationWarningCode.MALFORMED_PACKET,
                reason=f"Could not extract packet fields: {type(exc).__name__}.",
            ),
        )


def normalize_stream(
    raw_packets: Iterable[ScapyPacket], start_index: int = 0
) -> Iterator[NormalizationResult]:
    """
    Normalize a stream of raw Scapy packets one at a time (never
    materializes a full list), yielding one NormalizationResult per
    packet with sequential, deterministic packet indexes starting at
    `start_index`.
    """
    for offset, raw_packet in enumerate(raw_packets):
        yield normalize_packet(raw_packet, packet_index=start_index + offset)


def normalize_capture(path) -> Iterator[NormalizationResult]:
    """
    Validate and stream-normalize an entire capture file end to end:
    ingestion (validate + open + stream raw packets) -> normalization
    (raw packet -> canonical Packet or warning). Never materializes the
    full capture in memory - packets are normalized one at a time as
    they're read.

    This is the function later stages (flow reconstruction, Stage 4)
    are expected to call; it is the only place normalization touches
    app.ingestion.
    """
    from app.ingestion.pcap_reader import PacketReader
    from app.ingestion.validators import validate_capture

    validate_capture(path)  # raises before any packet is streamed

    with PacketReader(path) as reader:
        yield from normalize_stream(reader.iter_raw())