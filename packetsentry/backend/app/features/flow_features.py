"""
Flow-level feature extraction.

Pure function over the Stage 4 Flow contract - never re-parses packets,
never touches Scapy, never reconstructs flow identity/direction/counts
(all already computed by app.flows.flow_reconstructor). This module
only derives further deterministic measurements from what Flow already
provides.
"""
from __future__ import annotations

import statistics
from typing import Optional

from app.features.feature_model import FlowFeatures
from app.flows.flow_model import Flow


def _safe_ratio(numerator: int, denominator: int) -> Optional[float]:
    """None when the denominator is zero, rather than 0.0 or inf."""
    if denominator == 0:
        return None
    return numerator / denominator


def _inter_arrival_stats(timestamps: list[float]) -> dict:
    """
    Compute inter-arrival-time statistics from a flow's packet
    timestamps (already in the order packets were observed - Stage 4
    does not sort them). Sorts a local copy first, since inter-arrival
    time is only meaningful between chronologically adjacent packets,
    regardless of capture/processing order.
    """
    if len(timestamps) < 2:
        return {
            "inter_arrival_mean_seconds": None,
            "inter_arrival_min_seconds": None,
            "inter_arrival_max_seconds": None,
            "inter_arrival_stddev_seconds": None,
            "inter_arrival_median_seconds": None,
        }

    ordered = sorted(timestamps)
    deltas = [b - a for a, b in zip(ordered, ordered[1:])]

    return {
        "inter_arrival_mean_seconds": statistics.mean(deltas),
        "inter_arrival_min_seconds": min(deltas),
        "inter_arrival_max_seconds": max(deltas),
        # Population stdev (not sample stdev) so a single-interval
        # flow (2 packets) is still well-defined (0.0) rather than
        # raising - statistics.stdev requires at least 2 data points,
        # pstdev works for 1+.
        "inter_arrival_stddev_seconds": statistics.pstdev(deltas),
        "inter_arrival_median_seconds": statistics.median(deltas),
    }


def extract_flow_features(flow: Flow) -> FlowFeatures:
    """Derive deterministic, explainable measurements from one Flow."""
    bytes_per_packet = _safe_ratio(flow.total_byte_count, flow.total_packet_count)

    packets_per_second: Optional[float] = None
    bytes_per_second: Optional[float] = None
    if flow.duration_seconds > 0:
        packets_per_second = flow.total_packet_count / flow.duration_seconds
        bytes_per_second = flow.total_byte_count / flow.duration_seconds

    inter_arrival = _inter_arrival_stats(flow.packet_timestamps)

    return FlowFeatures(
        flow_key=flow.flow_key,
        ip_version=flow.ip_version,
        transport_protocol=flow.transport_protocol,
        src_ip=flow.forward_endpoint.ip,
        dst_ip=flow.reverse_endpoint.ip,
        src_port=flow.forward_endpoint.port,
        dst_port=flow.reverse_endpoint.port,
        start_time=flow.start_time,
        end_time=flow.end_time,
        duration_seconds=flow.duration_seconds,
        total_packet_count=flow.total_packet_count,
        total_byte_count=flow.total_byte_count,
        forward_packet_count=flow.forward_packet_count,
        reverse_packet_count=flow.reverse_packet_count,
        forward_byte_count=flow.forward_byte_count,
        reverse_byte_count=flow.reverse_byte_count,
        forward_reverse_packet_ratio=_safe_ratio(
            flow.forward_packet_count, flow.reverse_packet_count
        ),
        forward_reverse_byte_ratio=_safe_ratio(
            flow.forward_byte_count, flow.reverse_byte_count
        ),
        bytes_per_packet=bytes_per_packet,
        packets_per_second=packets_per_second,
        bytes_per_second=bytes_per_second,
        tcp_flags=flow.tcp_flags,
        dns_query_names=list(flow.dns_query_names),
        dns_query_count=len(flow.dns_query_names),
        **inter_arrival,
    )