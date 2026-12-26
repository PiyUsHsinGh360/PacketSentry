"""
Beaconing Detector (Stage 9).

Identifies repeated outbound communication CONSISTENT WITH periodic
automated communication ("beaconing"): a stable source/destination/
port/protocol pairing, observed enough times, over a long enough span,
with sufficiently regular timing between connections - never a single
metric alone. Explicitly never claims malicious intent, a C2 channel,
or a malware family - only that the described pattern was observed.
Legitimate periodic traffic (NTP, health checks, telemetry, update
mechanisms, API polling) is expected to and will produce some of these
signals; the detector's false-positive defense is requiring several of
them together plus hard minimum-evidence gates, not any single signal.

Consumes app.features.FlowFeatures only (via the Stage 6 FeatureSet
contract) - never Scapy, never raw packets, never Flow internals
directly. Per-connection timing is derived from each flow's own
`start_time` (one flow = one connection/communication event) using the
generic `app.features.timing_stats.compute_interval_statistics`
helper - not detector-only math, reusable by future detectors.

Grouping/evaluation model deliberately differs from Port Scan (ADR-017)
and DNS Tunneling (ADR-018), which both bucket each group into
fixed-width time windows: beaconing is fundamentally about SUSTAINED
regularity across the whole observed relationship, and chopping a
continuous beacon into arbitrary fixed windows would fragment the very
interval sequence being measured and could hide or fabricate
regularity at the window edges. Instead, each (source, destination,
port, protocol) group's FULL interval sequence is evaluated once,
gated by an explicit minimum observation count AND a minimum observed
duration (see ADR-019) - "sustained" is enforced directly rather than
inferred from a window count.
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
from app.features.timing_stats import coefficient_of_variation, compute_interval_statistics
from app.normalization.packet_model import TransportProtocol

# --- configuration keys and heuristic defaults ---
#
# Practical starting heuristics, not empirically validated or
# "universally correct" security boundaries - see
# docs/DETECTION_CATALOG.md for the honest rationale. Every value is
# read from DetectorConfig.parameters with these as fallback defaults,
# never hardcoded inline in the logic below.

# --- hard gates (both must pass before any signal is evaluated) ---

MINIMUM_OBSERVATIONS_KEY = "minimum_observations"
MINIMUM_OBSERVATIONS_DEFAULT = 6  # connections (flows) to the same group

MINIMUM_DURATION_SECONDS_KEY = "minimum_duration_seconds"
MINIMUM_DURATION_SECONDS_DEFAULT = 180.0  # 3 minutes - "sustained", not a brief burst

# --- signals (evaluated only once both gates above pass) ---

MAX_INTERVAL_CV_KEY = "max_interval_coefficient_of_variation"
MAX_INTERVAL_CV_DEFAULT = 0.5

MAX_INTERVAL_JITTER_RATIO_KEY = "max_interval_jitter_ratio"
MAX_INTERVAL_JITTER_RATIO_DEFAULT = 1.0  # every interval within [0.5x, 2x] of the median

MAX_PACKET_COUNT_CV_KEY = "max_packet_count_coefficient_of_variation"
MAX_PACKET_COUNT_CV_DEFAULT = 0.75  # generous - traffic shape is a secondary signal only

REQUIRED_SIGNAL_COUNT_KEY = "required_signal_count"
REQUIRED_SIGNAL_COUNT_DEFAULT = 2  # out of the 3 signals below


def _group_key(flow: FlowFeatures) -> tuple[str, str, int, str]:
    return (flow.src_ip, flow.dst_ip, flow.dst_port, flow.transport_protocol.value)


def _eligible(flow: FlowFeatures) -> bool:
    """TCP/UDP only - ICMP has no destination-port concept to group
    on, and treating ICMP echo periodicity as beaconing evidence would
    need its own justification and tests this stage does not build
    (deliberately excluded, not an oversight - see
    docs/DECISION_LOG.md ADR-019)."""
    return (
        flow.transport_protocol in (TransportProtocol.TCP, TransportProtocol.UDP)
        and flow.dst_port is not None
    )


class BeaconingDetector(Detector):
    """Multi-signal heuristic detector for network behavior consistent
    with periodic automated communication."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="beaconing",
            display_name="Beaconing",
            category="periodic_communication",
            description=(
                "Flags repeated outbound communication to a stable "
                "destination/port/protocol consistent with POSSIBLE "
                "periodic automated communication: enough observations, "
                "over a sustained span, with sufficiently regular timing "
                "between connections. Requires multiple signals together - "
                "never periodicity alone - because legitimate software "
                "(NTP, health checks, telemetry, update mechanisms, API "
                "polling) also produces periodic traffic. Never claims a "
                "C2 channel or malicious intent."
            ),
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        eligible_flows = [f for f in features.flow_features if _eligible(f)]
        if not eligible_flows:
            return []

        groups: dict[tuple[str, str, int, str], list[FlowFeatures]] = defaultdict(list)
        for flow in eligible_flows:
            groups[_group_key(flow)].append(flow)

        minimum_observations = int(
            config.parameters.get(MINIMUM_OBSERVATIONS_KEY, MINIMUM_OBSERVATIONS_DEFAULT)
        )
        minimum_duration_seconds = float(
            config.parameters.get(MINIMUM_DURATION_SECONDS_KEY, MINIMUM_DURATION_SECONDS_DEFAULT)
        )
        max_interval_cv = float(config.parameters.get(MAX_INTERVAL_CV_KEY, MAX_INTERVAL_CV_DEFAULT))
        max_interval_jitter_ratio = float(
            config.parameters.get(MAX_INTERVAL_JITTER_RATIO_KEY, MAX_INTERVAL_JITTER_RATIO_DEFAULT)
        )
        max_packet_count_cv = float(
            config.parameters.get(MAX_PACKET_COUNT_CV_KEY, MAX_PACKET_COUNT_CV_DEFAULT)
        )
        required_signal_count = int(
            config.parameters.get(REQUIRED_SIGNAL_COUNT_KEY, REQUIRED_SIGNAL_COUNT_DEFAULT)
        )

        thresholds = {
            "minimum_observations": minimum_observations,
            "minimum_duration_seconds": minimum_duration_seconds,
            "max_interval_cv": max_interval_cv,
            "max_interval_jitter_ratio": max_interval_jitter_ratio,
            "max_packet_count_cv": max_packet_count_cv,
            "required_signal_count": required_signal_count,
        }

        detections: list[RawDetection] = []
        for (src_ip, dst_ip, dst_port, protocol), group_flows in groups.items():
            detection = self._evaluate_group(
                src_ip, dst_ip, dst_port, protocol, group_flows, thresholds
            )
            if detection is not None:
                detections.append(detection)
        return detections

    def _evaluate_group(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        group_flows: list[FlowFeatures],
        thresholds: dict,
    ) -> Optional[RawDetection]:
        observation_count = len(group_flows)
        if observation_count < thresholds["minimum_observations"]:
            return None

        ordered_flows = sorted(group_flows, key=lambda f: f.start_time)
        start_times = [f.start_time for f in ordered_flows]
        duration_seconds = start_times[-1] - start_times[0]
        if duration_seconds < thresholds["minimum_duration_seconds"]:
            return None

        stats = compute_interval_statistics(start_times)
        # observation_count >= minimum_observations (>=2 given the
        # default) guarantees interval_count >= 1, but guard anyway -
        # never divide by/reason about zero intervals.
        if stats.interval_count == 0:
            return None

        signal_low_cv = (
            stats.coefficient_of_variation is not None
            and stats.coefficient_of_variation <= thresholds["max_interval_cv"]
        )

        jitter_ratio = thresholds["max_interval_jitter_ratio"]
        if stats.median_seconds is not None and stats.median_seconds > 0:
            lower_bound = stats.median_seconds * (1 - jitter_ratio)
            upper_bound = stats.median_seconds * (1 + jitter_ratio)
            signal_bounded_jitter = (
                stats.min_seconds is not None
                and stats.max_seconds is not None
                and stats.min_seconds >= lower_bound
                and stats.max_seconds <= upper_bound
            )
        else:
            signal_bounded_jitter = False

        packet_counts = [float(f.total_packet_count) for f in ordered_flows]
        packet_count_cv = coefficient_of_variation(packet_counts)
        signal_consistent_traffic_shape = (
            packet_count_cv is not None and packet_count_cv <= thresholds["max_packet_count_cv"]
        )

        triggered_signals = [
            name
            for name, present in (
                ("low_interval_variance", signal_low_cv),
                ("bounded_jitter", signal_bounded_jitter),
                ("consistent_traffic_shape", signal_consistent_traffic_shape),
            )
            if present
        ]

        if len(triggered_signals) < thresholds["required_signal_count"]:
            return None

        return RawDetection(
            detector_id=self.metadata.detector_id,
            observed_at=start_times[0],
            affected_flow_keys=[f.flow_key for f in ordered_flows],
            affected_hosts=[src_ip, dst_ip],
            observed_metrics={
                "destination_port": dst_port,
                "transport_protocol": protocol,
                "observation_count": observation_count,
                "interval_count": stats.interval_count,
                "duration_seconds": duration_seconds,
                "mean_interval_seconds": stats.mean_seconds,
                "median_interval_seconds": stats.median_seconds,
                "stddev_interval_seconds": stats.stddev_seconds,
                "min_interval_seconds": stats.min_seconds,
                "max_interval_seconds": stats.max_seconds,
                "interval_coefficient_of_variation": stats.coefficient_of_variation,
                "packet_count_coefficient_of_variation": packet_count_cv,
                "triggered_signals": triggered_signals,
            },
            triggering_conditions=dict(thresholds),
            explanation=(
                f"Observed {observation_count} communications from {src_ip} to "
                f"{dst_ip}:{dst_port} ({protocol}) over "
                f"{duration_seconds:.0f}s ({duration_seconds / 60:.1f} min). "
                f"Inter-arrival intervals had a median of "
                f"{stats.median_seconds:.1f}s"
                + (
                    f" and a coefficient of variation of "
                    f"{stats.coefficient_of_variation:.2f}"
                    if stats.coefficient_of_variation is not None
                    else ""
                )
                + f". {len(triggered_signals)} of 3 supporting signals were "
                f"present ({', '.join(triggered_signals)}). This behavior is "
                f"CONSISTENT WITH automated periodic communication; PCAP "
                f"metadata alone does not establish malicious intent, and "
                f"many legitimate systems (NTP, health checks, telemetry, "
                f"update mechanisms, API polling) also produce periodic "
                f"traffic."
            ),
            evidence_packet_indices=[],
        )
