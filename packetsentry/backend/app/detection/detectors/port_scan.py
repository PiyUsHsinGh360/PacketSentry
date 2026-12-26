"""
Port Scan Detector (Stage 7) - the first real security detector.

Identifies network behavior CONSISTENT WITH port scanning: many
distinct destination ports from one source to one destination
("vertical"), or one source contacting the same/related port across
many destination hosts ("horizontal"). This never claims an attacker
identity or intent - only that observed traffic matches a scanning
pattern, with the exact evidence that triggered it.

Consumes app.features.FlowFeatures only (via the Stage 6 FeatureSet
contract) - never Scapy, never raw packets, never Flow internals
directly. ICMP is explicitly excluded (no port concept - see
docs/DECISION_LOG.md ADR-017); grouping is TCP/UDP only.

Windowing is done PER (source, destination) or PER (source, port)
group, anchored to that group's own earliest flow - deliberately not
a call to app.features.extract_window_features(), which windows the
*entire* capture globally and would mix unrelated hosts/ports into
the same window bucket. This is detector-specific grouping logic
applied to the existing per-flow rows, not a new feature layer.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Optional

from app.detection.detector_base import (
    Detector,
    DetectorConfig,
    DetectorMetadata,
    FeatureSet,
    RawDetection,
)
from app.features.feature_model import FlowFeatures
from app.normalization.packet_model import TransportProtocol

# --- configuration keys and heuristic defaults ---
#
# These are practical starting heuristics, not empirically validated
# or "universally correct" values - see docs/DETECTION_CATALOG.md for
# the honest rationale. Every value is read from DetectorConfig.parameters
# with these as fallback defaults, never hardcoded inline in the logic
# below.

VERTICAL_UNIQUE_PORTS_THRESHOLD_KEY = "vertical_unique_ports_threshold"
VERTICAL_UNIQUE_PORTS_THRESHOLD_DEFAULT = 20

HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_KEY = "horizontal_unique_hosts_threshold"
HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_DEFAULT = 15

WINDOW_SECONDS_KEY = "window_seconds"
# Falls back to Settings.feature_window_seconds when not overridden in
# DetectorConfig.parameters (see _resolve_window_seconds below).

_SCANNABLE_TRANSPORTS = {TransportProtocol.TCP, TransportProtocol.UDP}


def _resolve_window_seconds(config: DetectorConfig) -> float:
    override = config.parameters.get(WINDOW_SECONDS_KEY)
    if override is not None:
        return float(override)
    from app.config import get_settings

    return get_settings().feature_window_seconds


def _bucket_by_window(
    flows: list[FlowFeatures], window_seconds: float
) -> dict[int, list[FlowFeatures]]:
    """
    Group flows into fixed-width windows anchored to the minimum
    start_time within THIS group (not the whole capture) - see module
    docstring for why this differs from extract_window_features().
    """
    if not flows:
        return {}
    t0 = min(f.start_time for f in flows)
    buckets: dict[int, list[FlowFeatures]] = defaultdict(list)
    for flow in flows:
        index = int((flow.start_time - t0) // window_seconds)
        buckets[index].append(flow)
    return buckets


class PortScanDetector(Detector):
    """Vertical and horizontal TCP/UDP port-scan heuristic detector."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="port_scan",
            display_name="Port Scan",
            category="network_scanning",
            description=(
                "Flags TCP/UDP traffic patterns consistent with port scanning: "
                "one source contacting many distinct ports on one destination "
                "(vertical), or one source contacting the same/related port "
                "across many destination hosts (horizontal). Does not claim "
                "attacker intent - only that the observed pattern matches "
                "scanning behavior."
            ),
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        scannable_flows = [
            f for f in features.flow_features if f.transport_protocol in _SCANNABLE_TRANSPORTS
        ]
        if not scannable_flows:
            return []

        window_seconds = _resolve_window_seconds(config)
        vertical_threshold = int(
            config.parameters.get(
                VERTICAL_UNIQUE_PORTS_THRESHOLD_KEY, VERTICAL_UNIQUE_PORTS_THRESHOLD_DEFAULT
            )
        )
        horizontal_threshold = int(
            config.parameters.get(
                HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_KEY,
                HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_DEFAULT,
            )
        )

        detections: list[RawDetection] = []
        detections.extend(
            self._detect_vertical(scannable_flows, window_seconds, vertical_threshold)
        )
        detections.extend(
            self._detect_horizontal(scannable_flows, window_seconds, horizontal_threshold)
        )
        return detections

    def _detect_vertical(
        self, flows: list[FlowFeatures], window_seconds: float, threshold: int
    ) -> list[RawDetection]:
        groups: dict[tuple[str, str], list[FlowFeatures]] = defaultdict(list)
        for flow in flows:
            groups[(flow.src_ip, flow.dst_ip)].append(flow)

        detections: list[RawDetection] = []
        for (src_ip, dst_ip), group_flows in groups.items():
            for window_flows in _bucket_by_window(group_flows, window_seconds).values():
                ports = {f.dst_port for f in window_flows if f.dst_port is not None}
                if len(ports) < threshold:
                    continue
                window_start = min(f.start_time for f in window_flows)
                detections.append(
                    RawDetection(
                        detector_id=self.metadata.detector_id,
                        observed_at=window_start,
                        affected_flow_keys=[f.flow_key for f in window_flows],
                        affected_hosts=[src_ip, dst_ip],
                        observed_metrics={
                            "scan_type": "vertical",
                            "unique_destination_ports": len(ports),
                            "flow_count": len(window_flows),
                            "window_seconds": window_seconds,
                        },
                        triggering_conditions={
                            VERTICAL_UNIQUE_PORTS_THRESHOLD_KEY: threshold,
                        },
                        explanation=(
                            f"Source {src_ip} contacted {len(ports)} distinct "
                            f"destination ports on {dst_ip} within a "
                            f"{window_seconds:.0f}-second observation window "
                            f"(configured threshold: {threshold})."
                        ),
                        evidence_packet_indices=[],
                    )
                )
        return detections

    def _detect_horizontal(
        self, flows: list[FlowFeatures], window_seconds: float, threshold: int
    ) -> list[RawDetection]:
        groups: dict[tuple[str, Optional[int]], list[FlowFeatures]] = defaultdict(list)
        for flow in flows:
            groups[(flow.src_ip, flow.dst_port)].append(flow)

        detections: list[RawDetection] = []
        for (src_ip, dst_port), group_flows in groups.items():
            for window_flows in _bucket_by_window(group_flows, window_seconds).values():
                hosts = {f.dst_ip for f in window_flows}
                if len(hosts) < threshold:
                    continue
                window_start = min(f.start_time for f in window_flows)
                detections.append(
                    RawDetection(
                        detector_id=self.metadata.detector_id,
                        observed_at=window_start,
                        affected_flow_keys=[f.flow_key for f in window_flows],
                        affected_hosts=[src_ip, *sorted(hosts)],
                        observed_metrics={
                            "scan_type": "horizontal",
                            "unique_destination_hosts": len(hosts),
                            "destination_port": dst_port,
                            "flow_count": len(window_flows),
                            "window_seconds": window_seconds,
                        },
                        triggering_conditions={
                            HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_KEY: threshold,
                        },
                        explanation=(
                            f"Source {src_ip} contacted {len(hosts)} distinct "
                            f"destination hosts on port {dst_port} within a "
                            f"{window_seconds:.0f}-second observation window "
                            f"(configured threshold: {threshold})."
                        ),
                        evidence_packet_indices=[],
                    )
                )
        return detections
