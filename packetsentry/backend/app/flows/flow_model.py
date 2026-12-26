"""
Canonical Flow model.

A Flow represents one bidirectional network conversation reconstructed
from normalized packets (app.normalization.Packet) - never from raw
Scapy objects. Only aggregate metadata is retained (counters,
timestamps, flags, packet indices) - not full packet copies - so flow
reconstruction stays memory-bounded by the number of distinct
conversations, not the number of packets.
"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from app.normalization.packet_model import NetworkProtocol, TransportProtocol


class Endpoint(BaseModel):
    """One side of a conversation. `port` is None for protocols that
    don't use ports (ICMP)."""

    ip: str
    port: Optional[int] = None


class TcpFlagSummary(BaseModel):
    """Whether each TCP flag (or flag combination) was observed at
    least once anywhere in the flow. Only populated for TCP flows."""

    saw_syn: bool = False
    saw_syn_ack: bool = False
    saw_ack: bool = False
    saw_fin: bool = False
    saw_rst: bool = False
    saw_psh: bool = False
    saw_urg: bool = False
    saw_ece: bool = False
    saw_cwr: bool = False


class Flow(BaseModel):
    """
    One reconstructed bidirectional conversation.

    `endpoint_a`/`endpoint_b` are canonically ordered (deterministic
    regardless of which side sent the first packet) and together with
    `ip_version`/`transport_protocol` make up the flow's identity.
    `forward_endpoint`/`reverse_endpoint` preserve actual observed
    direction: forward is whichever endpoint sent the FIRST packet
    seen for this flow, not an arbitrary/sorted choice.
    """

    flow_key: str
    ip_version: NetworkProtocol
    transport_protocol: TransportProtocol

    endpoint_a: Endpoint
    endpoint_b: Endpoint
    forward_endpoint: Endpoint
    reverse_endpoint: Endpoint

    start_time: float
    end_time: float
    duration_seconds: float

    total_packet_count: int
    total_byte_count: int
    forward_packet_count: int
    forward_byte_count: int
    reverse_packet_count: int
    reverse_byte_count: int

    tcp_flags: Optional[TcpFlagSummary] = None

    # Ordered references into the capture (Packet.packet_index values)
    # for evidence/investigation - never raw packet copies.
    packet_indices: list[int] = []

    # Parallel array of each packet's timestamp, same order as
    # packet_indices. Added for Stage 5 (feature extraction) so
    # inter-arrival-time statistics can be computed without Stage 5
    # needing to re-read the capture or retain full packet objects -
    # see docs/DECISION_LOG.md ADR-015. Floats only, never raw packets.
    packet_timestamps: list[float] = []

    # DNS question names observed in this flow's FORWARD direction only
    # (i.e. query messages sent by whichever endpoint sent this flow's
    # first packet - never response messages). Added for Stage 8 so DNS
    # feature/detector layers don't need to re-read the capture or
    # touch Scapy - a small, generic addition (any future DNS-aware
    # feature can reuse it, not just tunneling detection), not
    # detector-specific state. Preserves duplicates and order as
    # observed; deduplication/interpretation is left to Stage 5/8.
    dns_query_names: list[str] = []