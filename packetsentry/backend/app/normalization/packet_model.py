"""
Canonical, framework-independent Packet model.

This is the ONLY packet representation every later PacketSentry layer
(flow reconstruction, protocol analysis, feature extraction, detection)
should consume. None of them need to know Scapy was ever involved.

No raw payload bytes are stored - only the metadata needed for flow
reconstruction, protocol analysis, and evidence. Fields are Optional
wherever Scapy cannot reliably provide them for a given packet; nothing
is invented.
"""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel


class NetworkProtocol(str, Enum):
    IPV4 = "IPV4"
    IPV6 = "IPV6"
    ARP = "ARP"
    OTHER = "OTHER"
    NONE = "NONE"  # no recognized network-layer header present


class TransportProtocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ICMPV6 = "ICMPV6"
    OTHER = "OTHER"
    NONE = "NONE"  # no recognized transport-layer header present


class TcpFlags(BaseModel):
    """Normalized TCP flags - one boolean per flag, not a Scapy flag string."""

    syn: bool = False
    ack: bool = False
    fin: bool = False
    rst: bool = False
    psh: bool = False
    urg: bool = False
    ece: bool = False
    cwr: bool = False


class EthernetInfo(BaseModel):
    src_mac: str
    dst_mac: str
    ethertype: Optional[int] = None


class IPv4Info(BaseModel):
    src_ip: str
    dst_ip: str
    ttl: Optional[int] = None
    protocol_number: Optional[int] = None
    identification: Optional[int] = None
    fragment_offset: Optional[int] = None
    more_fragments: Optional[bool] = None
    dont_fragment: Optional[bool] = None


class IPv6Info(BaseModel):
    src_ip: str
    dst_ip: str
    next_header: Optional[int] = None
    hop_limit: Optional[int] = None


class TcpInfo(BaseModel):
    src_port: int
    dst_port: int
    seq: Optional[int] = None
    ack: Optional[int] = None
    window: Optional[int] = None
    flags: TcpFlags = TcpFlags()


class UdpInfo(BaseModel):
    src_port: int
    dst_port: int
    length: Optional[int] = None


class IcmpInfo(BaseModel):
    type: Optional[int] = None
    code: Optional[int] = None


class ArpInfo(BaseModel):
    operation: Optional[int] = None  # 1 = request, 2 = reply (raw Scapy value preserved)
    sender_mac: Optional[str] = None
    sender_ip: Optional[str] = None
    target_mac: Optional[str] = None
    target_ip: Optional[str] = None


class DnsQuestion(BaseModel):
    """One question record from a DNS message. `name` is the queried
    name exactly as Scapy decoded it, with the trailing root-label dot
    stripped (Scapy always includes it; PacketSentry treats it as
    formatting, not data)."""

    name: str
    qtype: Optional[int] = None  # raw DNS QTYPE value (1=A, 28=AAAA, ...), never decoded to a label here


class DnsInfo(BaseModel):
    """
    Normalized DNS message metadata (Stage 8). DNS-over-UDP only - see
    docs/DECISION_LOG.md for why DNS-over-TCP is out of scope for now.

    Only question names are retained, never answer record data/payload
    - PacketSentry's DNS detector reasons about what was *asked*, not
    resolved content. `is_response` distinguishes query (0) vs
    response (1) messages per the DNS header QR bit.
    """

    is_response: bool
    question_count: int
    answer_count: int
    questions: list[DnsQuestion] = []
    response_code: Optional[int] = None  # only meaningful when is_response is True


class Packet(BaseModel):
    """
    Canonical normalized packet. Framework-independent - nothing here
    is a Scapy object or type.
    """

    packet_index: int
    timestamp: float
    packet_length: int
    captured_length: Optional[int] = None

    network_protocol: NetworkProtocol = NetworkProtocol.NONE
    transport_protocol: TransportProtocol = TransportProtocol.NONE

    ethernet: Optional[EthernetInfo] = None
    ipv4: Optional[IPv4Info] = None
    ipv6: Optional[IPv6Info] = None
    tcp: Optional[TcpInfo] = None
    udp: Optional[UdpInfo] = None
    icmp: Optional[IcmpInfo] = None
    arp: Optional[ArpInfo] = None
    dns: Optional[DnsInfo] = None

    # Convenience accessors used heavily by later stages (flow
    # reconstruction keys flows on these). Populated from whichever
    # network/transport layer was actually present - never invented.
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None