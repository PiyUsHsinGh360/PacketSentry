"""
PacketSentry normalization layer.

Public surface (import from here, not from submodules):

    from app.normalization import (
        normalize_packet,
        normalize_stream,
        normalize_capture,
        Packet,
        NormalizationResult,
        NormalizationWarning,
    )

This layer converts raw Scapy packets into PacketSentry's canonical
Packet model. It has no knowledge of flows, protocols-as-behavior, or
detections - those belong to later stages.
"""
from app.normalization.packet_model import (
    ArpInfo,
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
from app.normalization.service import normalize_capture, normalize_packet, normalize_stream

__all__ = [
    "normalize_packet",
    "normalize_stream",
    "normalize_capture",
    "Packet",
    "EthernetInfo",
    "IPv4Info",
    "IPv6Info",
    "TcpInfo",
    "TcpFlags",
    "UdpInfo",
    "IcmpInfo",
    "ArpInfo",
    "NetworkProtocol",
    "TransportProtocol",
    "NormalizationResult",
    "NormalizationWarning",
    "NormalizationWarningCode",
]
