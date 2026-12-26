"""
Canonical feature models.

These describe OBSERVED network behavior only - never a detection
verdict, severity, or ATT&CK mapping. That interpretation is Stage 6's
job. Every field here answers "what happened", never "is this bad".

Missing/undefined values are represented as `None`, never fabricated
as 0 or a sentinel unless 0 is the semantically correct value (e.g.
`reverse_packet_count = 0` for a flow that genuinely saw no reverse
traffic is correct; a ratio that would require dividing by that zero
is `None`, not `0.0` or `inf`).
"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from app.flows.flow_model import TcpFlagSummary
from app.normalization.packet_model import NetworkProtocol, TransportProtocol


class FlowFeatures(BaseModel):
    """Deterministic, explainable measurements derived from one Flow."""

    flow_key: str
    ip_version: NetworkProtocol
    transport_protocol: TransportProtocol

    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    start_time: float
    end_time: float
    duration_seconds: float

    total_packet_count: int
    total_byte_count: int
    forward_packet_count: int
    reverse_packet_count: int
    forward_byte_count: int
    reverse_byte_count: int

    # None when the denominator would be zero (e.g. no reverse traffic
    # observed, or a zero-duration flow) rather than 0.0 or infinity.
    forward_reverse_packet_ratio: Optional[float] = None
    forward_reverse_byte_ratio: Optional[float] = None
    bytes_per_packet: Optional[float] = None
    packets_per_second: Optional[float] = None
    bytes_per_second: Optional[float] = None

    tcp_flags: Optional[TcpFlagSummary] = None

    # DNS query names observed in this flow's forward direction (Stage
    # 8) - passed through from `Flow.dns_query_names` unchanged. Empty
    # for any flow that carried no DNS queries (i.e. almost every
    # flow). `dns_query_count` is `len(dns_query_names)`, kept as its
    # own field so consumers don't need to re-derive it.
    dns_query_names: list[str] = []
    dns_query_count: int = 0

    # Inter-arrival-time statistics across every packet in the flow,
    # in the order observed. None when fewer than 2 packets exist (no
    # interval can be computed).
    inter_arrival_mean_seconds: Optional[float] = None
    inter_arrival_min_seconds: Optional[float] = None
    inter_arrival_max_seconds: Optional[float] = None
    inter_arrival_stddev_seconds: Optional[float] = None
    inter_arrival_median_seconds: Optional[float] = None


class HostFeatures(BaseModel):
    """Deterministic measurements describing one host's behavior
    across all observed flows it participated in."""

    host_ip: str

    total_flows: int
    outbound_flow_count: int  # flows where this host sent the first packet
    inbound_flow_count: int  # flows where this host received the first packet

    unique_destination_ips: int
    unique_destination_ports: int
    unique_source_ports: int

    tcp_flow_count: int
    udp_flow_count: int
    icmp_flow_count: int

    total_packet_count: int
    total_byte_count: int

    first_seen: float
    last_seen: float


class WindowFeatures(BaseModel):
    """Deterministic measurements aggregated over one fixed-width time
    window. Windows are anchored to the earliest flow start_time seen
    across the input and are only emitted for windows that actually
    contain at least one flow (see docs/DECISION_LOG.md ADR-016)."""

    window_index: int
    window_start: float
    window_end: float

    flow_count: int
    packet_count: int
    byte_count: int
    unique_destination_ips: int
    unique_destination_ports: int
    unique_source_ports: int

class ArpObservation(BaseModel):
    """
    One normalized ARP packet's mapping-relevant fields (Stage 10).

    ARP is deliberately NOT modeled as a Flow (see docs/DECISION_LOG.md
    Stage 4 - ARP has no ports, no bidirectional session, and forcing
    it into the Flow model would misrepresent it). This is therefore
    the first feature-layer model extracted directly from `Packet`
    rather than from `Flow`/`FlowFeatures` - see
    `app/features/arp_features.py`. Generic and reusable by any future
    detector reasoning about observed IP<->MAC mappings, not
    spoofing-specific.
    """

    timestamp: float
    packet_index: int
    operation: Optional[int] = None  # 1 = request, 2 = reply (raw value, never decoded to a label here)
    sender_ip: Optional[str] = None
    sender_mac: Optional[str] = None
    target_ip: Optional[str] = None
    target_mac: Optional[str] = None
    # Standard heuristic: sender_ip == target_ip means the host is
    # announcing its own mapping unsolicited (RFC 5227-style), not
    # responding to a genuine request for someone else's mapping.
    is_gratuitous: bool = False
