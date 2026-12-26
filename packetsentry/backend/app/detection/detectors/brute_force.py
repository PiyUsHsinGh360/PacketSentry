"""
Brute Force Detector (Stage 10).

Identifies repeated connection-attempt behavior CONSISTENT WITH brute
force / credential-guessing activity against a service commonly
associated with authentication. This is a CONNECTION-METADATA-ONLY
heuristic - PacketSentry performs no application-layer/payload
inspection anywhere in this architecture (see docs/ARCHITECTURE.md),
so it cannot observe usernames, passwords, authentication banners, or
success/failure indicators. It therefore NEVER claims:

- that authentication was attempted at all (only that connections to a
  commonly-authenticated port occurred in a pattern consistent with
  attempts)
- that any attempt succeeded or failed
- that credentials were compromised

Consumes app.features.FlowFeatures only (via the Stage 6 FeatureSet
contract) - never Scapy, never raw packets, never Flow internals
directly. Reuses the generic
`app.features.timing_stats.coefficient_of_variation` helper (Stage 9)
for its traffic-shape signal rather than duplicating the calculation.

Grouping/clustering follows the same per-group pattern PortScanDetector
(ADR-017) and DnsTunnelingDetector (ADR-018) use for grouping, but NOT
their fixed-grid time-windowing: brute force clusters attempts by GAP
between consecutive events (see `_cluster_by_gap`) rather than bucketing
into absolute, calendar-aligned windows - a single continuous burst
must never be artificially fragmented into multiple detections (or
worse, fragments that individually fall below the attempt threshold)
merely because it happens to straddle a fixed bucket boundary.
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
from app.features.timing_stats import coefficient_of_variation
from app.normalization.packet_model import TransportProtocol

# --- configuration keys and heuristic defaults ---
#
# Practical starting heuristics, not empirically validated or
# "universally correct" security boundaries - see
# docs/DETECTION_CATALOG.md. Every value is read from
# DetectorConfig.parameters with these as fallback defaults.

AUTH_PORTS_KEY = "authentication_ports"
# Commonly authenticated TCP services - a heuristic starting list, not
# a claim that traffic on these ports IS authentication traffic (no
# payload inspection confirms this) or that other ports never carry
# authentication (e.g. app-specific login endpoints on 8080/8443 are
# just as real but not guessable from port number alone).
AUTH_PORTS_DEFAULT = (22, 21, 23, 3389, 445, 3306, 1433, 5432)

MINIMUM_ATTEMPTS_KEY = "minimum_attempts"
MINIMUM_ATTEMPTS_DEFAULT = 8  # connections within one burst (see _cluster_by_gap)

OBSERVATION_WINDOW_SECONDS_KEY = "observation_window_seconds"
# The maximum gap, in seconds, allowed between two CONSECUTIVE attempts
# for them to still be considered part of the same ongoing burst (see
# _cluster_by_gap) - not a fixed calendar-aligned bucket width.
OBSERVATION_WINDOW_SECONDS_DEFAULT = 60.0

MAX_AVERAGE_SESSION_SECONDS_KEY = "max_average_session_seconds"
MAX_AVERAGE_SESSION_SECONDS_DEFAULT = 5.0  # attempts are typically brief

MAX_PACKET_COUNT_CV_KEY = "max_packet_count_coefficient_of_variation"
MAX_PACKET_COUNT_CV_DEFAULT = 0.5  # repeated attempts often look structurally similar

REQUIRED_SIGNAL_COUNT_KEY = "required_signal_count"
REQUIRED_SIGNAL_COUNT_DEFAULT = 1  # of the 2 secondary signals below


def _eligible(flow: FlowFeatures, auth_ports: set[int]) -> bool:
    return flow.transport_protocol == TransportProtocol.TCP and flow.dst_port in auth_ports


def _group_key(flow: FlowFeatures) -> tuple[str, str, int]:
    return (flow.src_ip, flow.dst_ip, flow.dst_port)


def _cluster_by_gap(flows: list[FlowFeatures], max_gap_seconds: float) -> list[list[FlowFeatures]]:
    """
    Group flows (sorted by start_time) into clusters, splitting
    wherever the gap between two consecutive attempts exceeds
    `max_gap_seconds` - i.e. "no attempt within this long means the
    burst ended". This is deliberately NOT fixed-grid window bucketing
    (the pattern PortScanDetector/DnsTunnelingDetector use, ADR-017/
    018): anchoring buckets to an absolute group-wide start time means
    a single continuous burst that happens to straddle a bucket
    boundary gets artificially fragmented - sometimes into multiple
    buckets that each independently qualify (producing duplicate
    detections for one burst), sometimes into fragments that
    individually fall below the attempt-count threshold even though
    the burst as a whole clearly would not (a false negative). Gap-based
    clustering has neither failure mode: one sustained burst of rapid
    attempts stays one cluster regardless of its absolute start time or
    total span, while two genuinely separate bursts (with a gap between
    them exceeding `max_gap_seconds`) are still correctly split apart.
    """
    if not flows:
        return []
    ordered = sorted(flows, key=lambda f: f.start_time)
    clusters: list[list[FlowFeatures]] = [[ordered[0]]]
    for previous, current in zip(ordered, ordered[1:]):
        if current.start_time - previous.start_time <= max_gap_seconds:
            clusters[-1].append(current)
        else:
            clusters.append([current])
    return clusters


class BruteForceDetector(Detector):
    """Multi-signal heuristic detector for connection patterns
    consistent with brute-force / credential-guessing attempts."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="brute_force",
            display_name="Brute Force",
            category="credential_access",
            description=(
                "Flags a burst of connection attempts from one source to "
                "one destination/port commonly associated with "
                "authentication, consistent with POSSIBLE brute-force or "
                "credential-guessing activity. Connection-metadata only - "
                "PacketSentry performs no payload inspection anywhere in "
                "this architecture, so it cannot confirm an authentication "
                "protocol was actually used, whether any attempt "
                "succeeded, or that credentials were compromised."
            ),
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        auth_ports = set(config.parameters.get(AUTH_PORTS_KEY, AUTH_PORTS_DEFAULT))
        eligible_flows = [f for f in features.flow_features if _eligible(f, auth_ports)]
        if not eligible_flows:
            return []

        groups: dict[tuple[str, str, int], list[FlowFeatures]] = defaultdict(list)
        for flow in eligible_flows:
            groups[_group_key(flow)].append(flow)

        minimum_attempts = int(
            config.parameters.get(MINIMUM_ATTEMPTS_KEY, MINIMUM_ATTEMPTS_DEFAULT)
        )
        window_seconds = float(
            config.parameters.get(OBSERVATION_WINDOW_SECONDS_KEY, OBSERVATION_WINDOW_SECONDS_DEFAULT)
        )
        max_average_session_seconds = float(
            config.parameters.get(
                MAX_AVERAGE_SESSION_SECONDS_KEY, MAX_AVERAGE_SESSION_SECONDS_DEFAULT
            )
        )
        max_packet_count_cv = float(
            config.parameters.get(MAX_PACKET_COUNT_CV_KEY, MAX_PACKET_COUNT_CV_DEFAULT)
        )
        required_signal_count = int(
            config.parameters.get(REQUIRED_SIGNAL_COUNT_KEY, REQUIRED_SIGNAL_COUNT_DEFAULT)
        )

        thresholds = {
            "minimum_attempts": minimum_attempts,
            "observation_window_seconds": window_seconds,
            "max_average_session_seconds": max_average_session_seconds,
            "max_packet_count_cv": max_packet_count_cv,
            "required_signal_count": required_signal_count,
        }

        detections: list[RawDetection] = []
        for (src_ip, dst_ip, dst_port), group_flows in groups.items():
            for cluster in _cluster_by_gap(group_flows, window_seconds):
                detection = self._evaluate_cluster(src_ip, dst_ip, dst_port, cluster, thresholds)
                if detection is not None:
                    detections.append(detection)
        return detections

    def _evaluate_cluster(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        cluster_flows: list[FlowFeatures],
        thresholds: dict,
    ) -> Optional[RawDetection]:
        attempt_count = len(cluster_flows)
        if attempt_count < thresholds["minimum_attempts"]:
            return None

        durations = [f.duration_seconds for f in cluster_flows]
        average_duration = sum(durations) / len(durations)
        signal_short_sessions = average_duration <= thresholds["max_average_session_seconds"]

        packet_counts = [float(f.total_packet_count) for f in cluster_flows]
        packet_count_cv = coefficient_of_variation(packet_counts)
        signal_consistent_shape = (
            packet_count_cv is not None and packet_count_cv <= thresholds["max_packet_count_cv"]
        )

        triggered_signals = [
            name
            for name, present in (
                ("short_sessions", signal_short_sessions),
                ("consistent_connection_shape", signal_consistent_shape),
            )
            if present
        ]
        if len(triggered_signals) < thresholds["required_signal_count"]:
            return None

        cluster_start = min(f.start_time for f in cluster_flows)
        cluster_end = max(f.end_time for f in cluster_flows)

        return RawDetection(
            detector_id=self.metadata.detector_id,
            observed_at=cluster_start,
            affected_flow_keys=[f.flow_key for f in cluster_flows],
            affected_hosts=[src_ip, dst_ip],
            observed_metrics={
                "destination_port": dst_port,
                "attempt_count": attempt_count,
                "window_seconds": thresholds["observation_window_seconds"],
                "average_session_duration_seconds": average_duration,
                "packet_count_coefficient_of_variation": packet_count_cv,
                "triggered_signals": triggered_signals,
            },
            triggering_conditions=dict(thresholds),
            explanation=(
                f"Observed {attempt_count} connection attempts from {src_ip} "
                f"to {dst_ip}:{dst_port} within a "
                f"{thresholds['observation_window_seconds']:.0f}s gap tolerance "
                f"(average session duration {average_duration:.1f}s). This "
                f"pattern is CONSISTENT WITH possible brute-force or "
                f"credential-guessing activity, based on connection "
                f"metadata only - PacketSentry does not inspect payload "
                f"content and cannot confirm that this traffic used an "
                f"authentication protocol, or whether any attempt "
                f"succeeded or failed. Burst span: {cluster_start:.1f}s to "
                f"{cluster_end:.1f}s."
            ),
            evidence_packet_indices=[],
        )
