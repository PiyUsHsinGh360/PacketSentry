"""
ARP Spoofing Detector (Stage 10).

Identifies CONFLICTING IP<->MAC mappings: the same IP address observed
associated with more than one distinct MAC address across the
capture. This is evidence of a conflicting mapping only - it never
claims confirmed spoofing, successful interception, credential theft,
traffic capture, attacker identity, or actual man-in-the-middle
impact. Legitimate causes of the same evidence include DHCP
reassignment, VM migration/failover, load balancers, and duplicate IP
misconfiguration; every explanation says so explicitly.

Consumes app.features.ArpObservation only (via the Stage 6 FeatureSet
contract, Stage 10's `arp_observations` addition) - never Scapy, never
raw packets. ARP is never modeled as a Flow (Stage 4 decision), so
this detector does not touch FlowFeatures at all.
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
from app.features.feature_model import ArpObservation

# --- configuration keys and heuristic defaults ---
#
# Practical starting heuristics, not empirically validated or
# "universally correct" security boundaries - see
# docs/DETECTION_CATALOG.md.

MINIMUM_MAPPING_OBSERVATIONS_KEY = "minimum_mapping_observations"
MINIMUM_MAPPING_OBSERVATIONS_DEFAULT = 3  # total ARP observations for the conflicting IP

REPEATED_CONFLICT_THRESHOLD_KEY = "repeated_conflict_threshold"
REPEATED_CONFLICT_THRESHOLD_DEFAULT = 4  # distinct from the base gate - "sustained", not a one-off

RAPID_CHANGE_WINDOW_SECONDS_KEY = "rapid_change_window_seconds"
RAPID_CHANGE_WINDOW_SECONDS_DEFAULT = 300.0  # 5 minutes - an active/ongoing conflict, not a slow lease change

REQUIRED_SIGNAL_COUNT_KEY = "required_signal_count"
REQUIRED_SIGNAL_COUNT_DEFAULT = 1  # of the 2 secondary signals below


class ArpSpoofingDetector(Detector):
    """Detector for conflicting IP<->MAC ARP mappings observed within
    one capture - never a confirmed-attack claim."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="arp_spoofing",
            display_name="ARP Spoofing (Potential)",
            category="network_layer_conflict",
            description=(
                "Flags an IP address observed associated with more than "
                "one distinct MAC address (a CONFLICTING mapping) within "
                "this capture - evidence of a conflict only, never "
                "confirmed spoofing, interception, or MITM impact. "
                "Legitimate causes (DHCP reassignment, VM migration, "
                "failover, duplicate IP misconfiguration) can produce the "
                "same evidence; PacketSentry cannot distinguish these from "
                "passive capture data alone."
            ),
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        observations = features.arp_observations
        if not observations:
            return []

        by_ip: dict[str, list[ArpObservation]] = defaultdict(list)
        for obs in observations:
            if obs.sender_ip is not None and obs.sender_mac is not None:
                by_ip[obs.sender_ip].append(obs)

        minimum_mapping_observations = int(
            config.parameters.get(
                MINIMUM_MAPPING_OBSERVATIONS_KEY, MINIMUM_MAPPING_OBSERVATIONS_DEFAULT
            )
        )
        repeated_conflict_threshold = int(
            config.parameters.get(REPEATED_CONFLICT_THRESHOLD_KEY, REPEATED_CONFLICT_THRESHOLD_DEFAULT)
        )
        rapid_change_window_seconds = float(
            config.parameters.get(
                RAPID_CHANGE_WINDOW_SECONDS_KEY, RAPID_CHANGE_WINDOW_SECONDS_DEFAULT
            )
        )
        required_signal_count = int(
            config.parameters.get(REQUIRED_SIGNAL_COUNT_KEY, REQUIRED_SIGNAL_COUNT_DEFAULT)
        )
        thresholds = {
            "minimum_mapping_observations": minimum_mapping_observations,
            "repeated_conflict_threshold": repeated_conflict_threshold,
            "rapid_change_window_seconds": rapid_change_window_seconds,
            "required_signal_count": required_signal_count,
        }

        detections: list[RawDetection] = []
        for ip, ip_observations in by_ip.items():
            detection = self._evaluate_ip(ip, ip_observations, thresholds)
            if detection is not None:
                detections.append(detection)
        return detections

    def _evaluate_ip(
        self, ip: str, observations: list[ArpObservation], thresholds: dict
    ) -> Optional[RawDetection]:
        distinct_macs = sorted({obs.sender_mac for obs in observations})
        total_observations = len(observations)

        if len(distinct_macs) < 2:
            return None  # a single, consistent mapping - nothing to flag
        if total_observations < thresholds["minimum_mapping_observations"]:
            return None

        ordered = sorted(observations, key=lambda o: o.timestamp)
        first_seen = ordered[0].timestamp
        last_seen = ordered[-1].timestamp

        signal_repeated_conflict = total_observations >= thresholds["repeated_conflict_threshold"]

        # Rapid change: find the shortest time gap between two
        # consecutive (in time) observations that used DIFFERENT MACs -
        # i.e. how quickly the claimed mapping actually flipped, not
        # just the overall capture span.
        min_flip_gap: Optional[float] = None
        for earlier, later in zip(ordered, ordered[1:]):
            if earlier.sender_mac != later.sender_mac:
                gap = later.timestamp - earlier.timestamp
                if min_flip_gap is None or gap < min_flip_gap:
                    min_flip_gap = gap
        signal_rapid_change = (
            min_flip_gap is not None and min_flip_gap <= thresholds["rapid_change_window_seconds"]
        )

        triggered_signals = [
            name
            for name, present in (
                ("repeated_conflict", signal_repeated_conflict),
                ("rapid_change", signal_rapid_change),
            )
            if present
        ]
        if len(triggered_signals) < thresholds["required_signal_count"]:
            return None

        mac_observation_counts = {mac: 0 for mac in distinct_macs}
        gratuitous_count = 0
        for obs in observations:
            mac_observation_counts[obs.sender_mac] += 1
            if obs.is_gratuitous:
                gratuitous_count += 1

        return RawDetection(
            detector_id=self.metadata.detector_id,
            observed_at=first_seen,
            affected_flow_keys=[],  # ARP has no Flow representation (Stage 4) - packet indices are the evidence
            affected_hosts=[ip, *distinct_macs],
            observed_metrics={
                "ip": ip,
                "observed_macs": distinct_macs,
                "mac_observation_counts": mac_observation_counts,
                "distinct_mac_count": len(distinct_macs),
                "total_observations": total_observations,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "minimum_flip_gap_seconds": min_flip_gap,
                "gratuitous_observation_count": gratuitous_count,
                "triggered_signals": triggered_signals,
            },
            triggering_conditions=dict(thresholds),
            explanation=(
                f"Potential ARP spoofing: IP {ip} was observed associated "
                f"with {len(distinct_macs)} different MAC addresses "
                f"({', '.join(distinct_macs)}) across {total_observations} "
                f"ARP observations between {first_seen:.1f}s and "
                f"{last_seen:.1f}s ({', '.join(triggered_signals)}). This "
                f"is evidence of a CONFLICTING mapping, not confirmed "
                f"spoofing - legitimate causes include DHCP reassignment, "
                f"VM migration, failover, or duplicate IP configuration. "
                f"PacketSentry cannot confirm attacker identity, "
                f"interception, or actual traffic capture from this "
                f"evidence alone."
            ),
            evidence_packet_indices=[obs.packet_index for obs in ordered],
        )
