"""
ARP observation extraction (Stage 10).

ARP is never modeled as a Flow (see docs/DECISION_LOG.md Stage 4), so
unlike every other feature-extraction module in this package, this one
consumes `Packet` objects directly rather than `Flow`/`FlowFeatures` -
still never Scapy, never raw bytes. This is the only place besides
normalization that reads `Packet.arp`.
"""
from __future__ import annotations

from typing import Iterable

from app.features.feature_model import ArpObservation
from app.normalization.packet_model import Packet


def extract_arp_observations(packets: Iterable[Packet]) -> list[ArpObservation]:
    """
    Extract one `ArpObservation` per packet that has ARP data
    (`Packet.arp is not None`), preserving capture order. Packets
    without ARP data are skipped entirely - never a fabricated
    all-None observation.
    """
    observations: list[ArpObservation] = []
    for packet in packets:
        if packet.arp is None:
            continue
        arp = packet.arp
        is_gratuitous = (
            arp.sender_ip is not None and arp.target_ip is not None and arp.sender_ip == arp.target_ip
        )
        observations.append(
            ArpObservation(
                timestamp=packet.timestamp,
                packet_index=packet.packet_index,
                operation=arp.operation,
                sender_ip=arp.sender_ip,
                sender_mac=arp.sender_mac,
                target_ip=arp.target_ip,
                target_mac=arp.target_mac,
                is_gratuitous=is_gratuitous,
            )
        )
    return observations
