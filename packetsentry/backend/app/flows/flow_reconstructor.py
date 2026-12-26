"""
Flow reconstruction service.

Consumes NormalizationResult objects (app.normalization) - never raw
Scapy packets - and aggregates them into bidirectional Flow objects
(flow_model.py).

Flow identity: (ip_version, transport_protocol, endpoint_low,
endpoint_high) where endpoint_low/endpoint_high are the flow's two
endpoints in a deterministic (sorted) order, so A->B and B->A packets
always resolve to the same flow key regardless of which side sent the
first packet. Direction (forward/reverse) is tracked separately and
reflects the ACTUAL first-observed sender - it is never inferred from
the sorted key order.

This is an offline, single-pass batch reconstructor: the input stream
is consumed one packet at a time (never materialized into a list -
memory use is bounded by the number of distinct flows, not the number
of packets), but Flow objects can only be finalized once the whole
capture has been seen, since a later packet could always extend an
existing flow. Flows are yielded only after the input is exhausted.

Scope (Stage 4): TCP and UDP flows keyed by (ip, port) pairs, plus a
reduced ICMP "flow" keyed by (ip, ip) pairs with no ports (ICMP has no
port concept - it is never forced into a port-based model). ARP is not
a flow (no IP layer) and packets without a usable IP-layer network
protocol are skipped entirely - see docs/DECISION_LOG.md.

Explicitly out of scope for Stage 4: TCP session/state-machine
splitting (e.g. treating a FIN followed by a new SYN on the same
5-tuple as a new logical flow). Every packet sharing a flow's identity
for the life of the capture belongs to one Flow object.

Stage 8 addition: forward-direction DNS query names (never responses)
are collected into `Flow.dns_query_names` alongside the existing
aggregate counters - still no raw packet copies retained.
"""
from __future__ import annotations

from typing import Iterable, Iterator, Optional

from app.flows.flow_model import Endpoint, Flow, TcpFlagSummary
from app.normalization.packet_model import NetworkProtocol, Packet, TransportProtocol
from app.normalization.result import NormalizationResult

_FLOWABLE_TRANSPORTS = {
    TransportProtocol.TCP,
    TransportProtocol.UDP,
    TransportProtocol.ICMP,
    TransportProtocol.ICMPV6,
}


def _endpoint_sort_key(ip: str, port: Optional[int]) -> tuple:
    # Ports are compared as -1 when absent (ICMP) so the sort is total
    # and consistent even though `None` and `int` aren't otherwise
    # comparable in Python.
    return (ip, port if port is not None else -1)


class _FlowAccumulator:
    """Mutable working state for one in-progress flow. Never exposed
    outside this module - converted to an immutable Flow at the end."""

    def __init__(
        self,
        flow_key: str,
        ip_version: NetworkProtocol,
        transport_protocol: TransportProtocol,
        forward_endpoint: Endpoint,
        reverse_endpoint: Endpoint,
        endpoint_a: Endpoint,
        endpoint_b: Endpoint,
        first_timestamp: float,
    ) -> None:
        self.flow_key = flow_key
        self.ip_version = ip_version
        self.transport_protocol = transport_protocol
        self.forward_endpoint = forward_endpoint
        self.reverse_endpoint = reverse_endpoint
        self.endpoint_a = endpoint_a
        self.endpoint_b = endpoint_b

        self.start_time = first_timestamp
        self.end_time = first_timestamp

        self.total_packet_count = 0
        self.total_byte_count = 0
        self.forward_packet_count = 0
        self.forward_byte_count = 0
        self.reverse_packet_count = 0
        self.reverse_byte_count = 0

        self.tcp_flags: Optional[TcpFlagSummary] = (
            TcpFlagSummary() if transport_protocol == TransportProtocol.TCP else None
        )
        self.packet_indices: list[int] = []
        self.packet_timestamps: list[float] = []
        self.dns_query_names: list[str] = []

    def add_packet(self, packet: Packet, is_forward: bool) -> None:
        self.start_time = min(self.start_time, packet.timestamp)
        self.end_time = max(self.end_time, packet.timestamp)

        self.total_packet_count += 1
        self.total_byte_count += packet.packet_length
        if is_forward:
            self.forward_packet_count += 1
            self.forward_byte_count += packet.packet_length
        else:
            self.reverse_packet_count += 1
            self.reverse_byte_count += packet.packet_length

        if self.tcp_flags is not None and packet.tcp is not None:
            flags = packet.tcp.flags
            self.tcp_flags.saw_syn |= flags.syn
            self.tcp_flags.saw_syn_ack |= flags.syn and flags.ack
            self.tcp_flags.saw_ack |= flags.ack
            self.tcp_flags.saw_fin |= flags.fin
            self.tcp_flags.saw_rst |= flags.rst
            self.tcp_flags.saw_psh |= flags.psh
            self.tcp_flags.saw_urg |= flags.urg
            self.tcp_flags.saw_ece |= flags.ece
            self.tcp_flags.saw_cwr |= flags.cwr

        self.packet_indices.append(packet.packet_index)
        self.packet_timestamps.append(packet.timestamp)

        if is_forward and packet.dns is not None and not packet.dns.is_response:
            for question in packet.dns.questions:
                self.dns_query_names.append(question.name)

    def finalize(self) -> Flow:
        duration = max(0.0, self.end_time - self.start_time)
        return Flow(
            flow_key=self.flow_key,
            ip_version=self.ip_version,
            transport_protocol=self.transport_protocol,
            endpoint_a=self.endpoint_a,
            endpoint_b=self.endpoint_b,
            forward_endpoint=self.forward_endpoint,
            reverse_endpoint=self.reverse_endpoint,
            start_time=self.start_time,
            end_time=self.end_time,
            duration_seconds=duration,
            total_packet_count=self.total_packet_count,
            total_byte_count=self.total_byte_count,
            forward_packet_count=self.forward_packet_count,
            forward_byte_count=self.forward_byte_count,
            reverse_packet_count=self.reverse_packet_count,
            reverse_byte_count=self.reverse_byte_count,
            tcp_flags=self.tcp_flags,
            packet_indices=list(self.packet_indices),
            packet_timestamps=list(self.packet_timestamps),
            dns_query_names=list(self.dns_query_names),
        )


def _make_flow_key(
    ip_version: NetworkProtocol,
    transport: TransportProtocol,
    ip_a: str,
    port_a: Optional[int],
    ip_b: str,
    port_b: Optional[int],
) -> str:
    port_a_str = str(port_a) if port_a is not None else "-"
    port_b_str = str(port_b) if port_b is not None else "-"
    return f"{ip_version.value}|{transport.value}|{ip_a}:{port_a_str}|{ip_b}:{port_b_str}"


def reconstruct_flows(normalized_results: Iterable[NormalizationResult]) -> Iterator[Flow]:
    """
    Aggregate a stream of NormalizationResults into Flow objects.

    Consumes the input one item at a time (streaming-compatible - the
    input is never materialized into a list); Flow objects themselves
    can only be finalized once the whole input is exhausted, since any
    later packet could extend an existing flow. An empty input yields
    zero flows. Packets with a normalization warning (success=False)
    are skipped, not treated as an error - they simply don't
    contribute to any flow.

    Yields Flow objects ordered by start_time, then flow_key, for
    deterministic output.
    """
    accumulators: dict[tuple, _FlowAccumulator] = {}

    for result in normalized_results:
        if not result.success or result.packet is None:
            continue
        packet = result.packet

        if packet.network_protocol not in (NetworkProtocol.IPV4, NetworkProtocol.IPV6):
            continue  # ARP, and anything without a usable IP layer, is not a flow
        if packet.transport_protocol not in _FLOWABLE_TRANSPORTS:
            continue
        if packet.src_ip is None or packet.dst_ip is None:
            continue

        src_ip, dst_ip = packet.src_ip, packet.dst_ip
        src_port, dst_port = packet.src_port, packet.dst_port

        src_sort_key = _endpoint_sort_key(src_ip, src_port)
        dst_sort_key = _endpoint_sort_key(dst_ip, dst_port)
        low_ip, low_port = (src_ip, src_port) if src_sort_key <= dst_sort_key else (dst_ip, dst_port)
        high_ip, high_port = (dst_ip, dst_port) if src_sort_key <= dst_sort_key else (src_ip, src_port)

        dict_key = (
            packet.network_protocol,
            packet.transport_protocol,
            low_ip,
            low_port,
            high_ip,
            high_port,
        )

        accumulator = accumulators.get(dict_key)
        if accumulator is None:
            flow_key = _make_flow_key(
                packet.network_protocol,
                packet.transport_protocol,
                low_ip,
                low_port,
                high_ip,
                high_port,
            )
            accumulator = _FlowAccumulator(
                flow_key=flow_key,
                ip_version=packet.network_protocol,
                transport_protocol=packet.transport_protocol,
                forward_endpoint=Endpoint(ip=src_ip, port=src_port),
                reverse_endpoint=Endpoint(ip=dst_ip, port=dst_port),
                endpoint_a=Endpoint(ip=low_ip, port=low_port),
                endpoint_b=Endpoint(ip=high_ip, port=high_port),
                first_timestamp=packet.timestamp,
            )
            accumulators[dict_key] = accumulator

        is_forward = (
            src_ip == accumulator.forward_endpoint.ip
            and src_port == accumulator.forward_endpoint.port
        )
        accumulator.add_packet(packet, is_forward=is_forward)

    finalized = [acc.finalize() for acc in accumulators.values()]
    finalized.sort(key=lambda flow: (flow.start_time, flow.flow_key))
    yield from finalized