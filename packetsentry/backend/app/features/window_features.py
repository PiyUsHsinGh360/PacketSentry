"""
Time-window feature extraction.

Buckets Flow objects into fixed-width time windows anchored to the
earliest flow start_time in the input, so window boundaries are
deterministic and reproducible for a given input regardless of
processing order.

Only windows that actually contain at least one flow are emitted
(sparse representation) - a long, sparsely-active capture with a small
window size would otherwise require materializing many empty window
entries for no analytical benefit. See docs/DECISION_LOG.md ADR-016.

Requires seeing the whole flow list before assigning window indices
(the anchor point is the minimum start_time across all flows), which
is consistent with Stage 4's own batch-finalization approach; the
input here is the small list of reconstructed Flow objects, not raw
packets, so this does not reintroduce full-capture materialization.
"""
from __future__ import annotations

from typing import Iterable

from app.config import get_settings
from app.features.feature_model import WindowFeatures
from app.flows.flow_model import Flow


class _WindowAccumulator:
    def __init__(self, window_index: int, window_start: float, window_end: float) -> None:
        self.window_index = window_index
        self.window_start = window_start
        self.window_end = window_end
        self.flow_count = 0
        self.packet_count = 0
        self.byte_count = 0
        self.destination_ips: set[str] = set()
        self.destination_ports: set[int] = set()
        self.source_ports: set[int] = set()

    def observe(self, flow: Flow) -> None:
        self.flow_count += 1
        self.packet_count += flow.total_packet_count
        self.byte_count += flow.total_byte_count
        self.destination_ips.add(flow.reverse_endpoint.ip)
        if flow.reverse_endpoint.port is not None:
            self.destination_ports.add(flow.reverse_endpoint.port)
        if flow.forward_endpoint.port is not None:
            self.source_ports.add(flow.forward_endpoint.port)

    def finalize(self) -> WindowFeatures:
        return WindowFeatures(
            window_index=self.window_index,
            window_start=self.window_start,
            window_end=self.window_end,
            flow_count=self.flow_count,
            packet_count=self.packet_count,
            byte_count=self.byte_count,
            unique_destination_ips=len(self.destination_ips),
            unique_destination_ports=len(self.destination_ports),
            unique_source_ports=len(self.source_ports),
        )


def extract_window_features(
    flows: Iterable[Flow], window_seconds: float | None = None
) -> list[WindowFeatures]:
    """
    Aggregate flows into fixed-width time windows.

    `window_seconds` defaults to the centrally configured
    `Settings.feature_window_seconds` when not given, so callers don't
    need to hardcode a value; still overridable per-call for testing
    or future detector-specific needs.

    Returns an empty list for empty input. Window boundaries are
    computed as `[t0 + i*window_seconds, t0 + (i+1)*window_seconds)`
    where `t0` is the minimum flow start_time in the input - fully
    deterministic for a given input, independent of flow ordering.
    """
    flows_list = list(flows)
    if not flows_list:
        return []

    if window_seconds is None:
        window_seconds = get_settings().feature_window_seconds

    t0 = min(flow.start_time for flow in flows_list)

    accumulators: dict[int, _WindowAccumulator] = {}
    for flow in flows_list:
        window_index = int((flow.start_time - t0) // window_seconds)
        if window_index not in accumulators:
            window_start = t0 + window_index * window_seconds
            window_end = window_start + window_seconds
            accumulators[window_index] = _WindowAccumulator(
                window_index, window_start, window_end
            )
        accumulators[window_index].observe(flow)

    ordered_indices = sorted(accumulators)
    return [accumulators[i].finalize() for i in ordered_indices]
