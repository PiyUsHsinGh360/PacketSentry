"""
Host-level feature extraction.

Aggregates each host's (IP's) behavior across every flow it appears
in. Consumes Flow objects only - never raw packets, never Scapy.

"Outbound" means this host sent the first packet observed for that
flow (i.e. it is the flow's forward_endpoint); "inbound" means the
host was the reverse_endpoint. A host can accumulate both kinds of
flows across a capture.
"""
from __future__ import annotations

from typing import Iterable

from app.features.feature_model import HostFeatures
from app.flows.flow_model import Flow
from app.normalization.packet_model import TransportProtocol


class _HostAccumulator:
    def __init__(self, host_ip: str, first_timestamp: float) -> None:
        self.host_ip = host_ip
        self.total_flows = 0
        self.outbound_flow_count = 0
        self.inbound_flow_count = 0
        self.destination_ips: set[str] = set()
        self.destination_ports: set[int] = set()
        self.source_ports: set[int] = set()
        self.tcp_flow_count = 0
        self.udp_flow_count = 0
        self.icmp_flow_count = 0
        self.total_packet_count = 0
        self.total_byte_count = 0
        self.first_seen = first_timestamp
        self.last_seen = first_timestamp

    def observe(self, flow: Flow) -> None:
        self.total_flows += 1
        self.total_packet_count += flow.total_packet_count
        self.total_byte_count += flow.total_byte_count
        self.first_seen = min(self.first_seen, flow.start_time)
        self.last_seen = max(self.last_seen, flow.end_time)

        if flow.transport_protocol == TransportProtocol.TCP:
            self.tcp_flow_count += 1
        elif flow.transport_protocol == TransportProtocol.UDP:
            self.udp_flow_count += 1
        elif flow.transport_protocol in (TransportProtocol.ICMP, TransportProtocol.ICMPV6):
            self.icmp_flow_count += 1

        if self.host_ip == flow.forward_endpoint.ip:
            self.outbound_flow_count += 1
            self.destination_ips.add(flow.reverse_endpoint.ip)
            if flow.reverse_endpoint.port is not None:
                self.destination_ports.add(flow.reverse_endpoint.port)
            if flow.forward_endpoint.port is not None:
                self.source_ports.add(flow.forward_endpoint.port)

        if self.host_ip == flow.reverse_endpoint.ip:
            self.inbound_flow_count += 1
            self.destination_ips.add(flow.forward_endpoint.ip)

    def finalize(self) -> HostFeatures:
        return HostFeatures(
            host_ip=self.host_ip,
            total_flows=self.total_flows,
            outbound_flow_count=self.outbound_flow_count,
            inbound_flow_count=self.inbound_flow_count,
            unique_destination_ips=len(self.destination_ips),
            unique_destination_ports=len(self.destination_ports),
            unique_source_ports=len(self.source_ports),
            tcp_flow_count=self.tcp_flow_count,
            udp_flow_count=self.udp_flow_count,
            icmp_flow_count=self.icmp_flow_count,
            total_packet_count=self.total_packet_count,
            total_byte_count=self.total_byte_count,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
        )


def extract_host_features(flows: Iterable[Flow]) -> dict[str, HostFeatures]:
    """
    Aggregate per-host behavior across a stream of Flow objects.
    Consumes the input one flow at a time (never requires a
    pre-materialized list); returns a dict keyed by host IP once the
    input is exhausted, since a host's totals can only be finalized
    after every flow it appears in has been seen.
    """
    accumulators: dict[str, _HostAccumulator] = {}

    for flow in flows:
        for host_ip in (flow.forward_endpoint.ip, flow.reverse_endpoint.ip):
            if host_ip not in accumulators:
                accumulators[host_ip] = _HostAccumulator(host_ip, flow.start_time)
            accumulators[host_ip].observe(flow)

    return {ip: acc.finalize() for ip, acc in accumulators.items()}
