"""
Suspicious Outbound Detector (Stage 10).

Intentionally a WEAK, low-confidence analyst-triage signal: surfaces
outbound communication from an internal host to a destination and/or
port that is genuinely RARE within THIS capture, for a human (or a
future correlation layer) to consider alongside other findings. It is
explicitly NOT a claim of malicious command-and-control, attacker
infrastructure, or compromise - the description and every explanation
say so.

Deliberately does NOT implement:
- any external reputation/threat-intelligence lookup (offline-only,
  see docs/PROJECT_STATE.md's offline-first principle)
- any MITRE ATT&CK mapping (a later, separate correlation layer's job)
- a naive "new external IP = suspicious" rule - rarity is measured
  against the WHOLE capture's actual traffic distribution, not novelty
  alone, specifically so that a first-seen-but-otherwise-ordinary CDN/
  API/telemetry destination does not trigger it just for being new.

Consumes app.features.FlowFeatures only (via the Stage 6 FeatureSet
contract) - never Scapy, never raw packets, never Flow internals
directly. Internal/external classification uses Python's standard
`ipaddress` module only (RFC 1918 / RFC 4193 private-range membership)
- no new normalization or feature-layer field was needed for this.
"""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from typing import Optional

from app.detection.detector_base import (
    Detector,
    DetectorConfig,
    DetectorMetadata,
    FeatureSet,
    RawDetection,
)
from app.features.feature_model import FlowFeatures

# --- configuration keys and heuristic defaults ---
#
# Practical starting heuristics, not empirically validated or
# "universally correct" security boundaries - see
# docs/DETECTION_CATALOG.md.

RARE_DESTINATION_COUNT_THRESHOLD_KEY = "rare_destination_count_threshold"
RARE_DESTINATION_COUNT_THRESHOLD_DEFAULT = 2  # flows to this exact dst_ip, capture-wide

RARE_PORT_COUNT_THRESHOLD_KEY = "rare_port_count_threshold"
RARE_PORT_COUNT_THRESHOLD_DEFAULT = 3  # flows to this exact dst_port, capture-wide

REQUIRED_SIGNAL_COUNT_KEY = "required_signal_count"
REQUIRED_SIGNAL_COUNT_DEFAULT = 1  # of the 2 rarity signals - intentionally permissive/weak


def _is_private(ip: str) -> bool:
    """True for RFC 1918 / RFC 4193 / loopback / link-local addresses.
    Malformed input is treated as NOT private (fails safe toward not
    flagging internal-only traffic as outbound), never raises."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


class SuspiciousOutboundDetector(Detector):
    """Weak, evidence-first signal surfacing rare outbound
    destination/port combinations for analyst triage - never a
    standalone malicious-intent claim."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="suspicious_outbound",
            display_name="Suspicious Outbound Communication",
            category="outbound_communication",
            description=(
                "Surfaces outbound communication from an internal host to "
                "a destination and/or port that is genuinely rare within "
                "this capture - an intentionally WEAK, low-confidence "
                "analyst-triage signal, not a malicious-intent or C2 "
                "claim. Rarity is measured against this capture's actual "
                "traffic distribution; being merely new is not enough. No "
                "external reputation lookup is ever performed."
            ),
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        all_flows = features.flow_features
        if not all_flows:
            return []

        # Capture-wide rarity statistics - computed once, over every
        # flow regardless of grouping, so a destination/port's rarity
        # reflects the WHOLE capture, not just one src/dst pairing.
        destination_frequency: Counter[str] = Counter(f.dst_ip for f in all_flows if f.dst_ip)
        port_frequency: Counter[int] = Counter(f.dst_port for f in all_flows if f.dst_port is not None)

        rare_destination_threshold = int(
            config.parameters.get(
                RARE_DESTINATION_COUNT_THRESHOLD_KEY, RARE_DESTINATION_COUNT_THRESHOLD_DEFAULT
            )
        )
        rare_port_threshold = int(
            config.parameters.get(RARE_PORT_COUNT_THRESHOLD_KEY, RARE_PORT_COUNT_THRESHOLD_DEFAULT)
        )
        required_signal_count = int(
            config.parameters.get(REQUIRED_SIGNAL_COUNT_KEY, REQUIRED_SIGNAL_COUNT_DEFAULT)
        )
        thresholds = {
            "rare_destination_count_threshold": rare_destination_threshold,
            "rare_port_count_threshold": rare_port_threshold,
            "required_signal_count": required_signal_count,
        }

        # Internal source -> external destination only (hard gate).
        eligible_flows = [
            f
            for f in all_flows
            if f.src_ip
            and f.dst_ip
            and f.dst_port is not None
            and _is_private(f.src_ip)
            and not _is_private(f.dst_ip)
        ]
        if not eligible_flows:
            return []

        groups: dict[tuple[str, str, int, str], list[FlowFeatures]] = defaultdict(list)
        for flow in eligible_flows:
            groups[(flow.src_ip, flow.dst_ip, flow.dst_port, flow.transport_protocol.value)].append(flow)

        detections: list[RawDetection] = []
        for (src_ip, dst_ip, dst_port, protocol), group_flows in groups.items():
            detection = self._evaluate_group(
                src_ip,
                dst_ip,
                dst_port,
                protocol,
                group_flows,
                destination_frequency[dst_ip],
                port_frequency[dst_port],
                thresholds,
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
        destination_total_count: int,
        port_total_count: int,
        thresholds: dict,
    ) -> Optional[RawDetection]:
        signal_rare_destination = destination_total_count <= thresholds["rare_destination_count_threshold"]
        signal_rare_port = port_total_count <= thresholds["rare_port_count_threshold"]

        triggered_signals = [
            name
            for name, present in (
                ("rare_destination", signal_rare_destination),
                ("rare_port", signal_rare_port),
            )
            if present
        ]
        if len(triggered_signals) < thresholds["required_signal_count"]:
            return None

        ordered = sorted(group_flows, key=lambda f: f.start_time)
        first_seen = ordered[0].start_time
        total_bytes = sum(f.total_byte_count for f in ordered)
        total_packets = sum(f.total_packet_count for f in ordered)

        return RawDetection(
            detector_id=self.metadata.detector_id,
            observed_at=first_seen,
            affected_flow_keys=[f.flow_key for f in ordered],
            affected_hosts=[src_ip, dst_ip],
            observed_metrics={
                "destination_port": dst_port,
                "transport_protocol": protocol,
                "flow_count": len(ordered),
                "total_packet_count": total_packets,
                "total_byte_count": total_bytes,
                "first_seen": first_seen,
                "destination_total_capture_count": destination_total_count,
                "port_total_capture_count": port_total_count,
                "triggered_signals": triggered_signals,
            },
            triggering_conditions=dict(thresholds),
            explanation=(
                f"Internal host {src_ip} communicated with {dst_ip}:{dst_port} "
                f"({protocol}), an external destination seen "
                f"{destination_total_count} time(s) and a port seen "
                f"{port_total_count} time(s) across this entire capture "
                f"({', '.join(triggered_signals)}). This is a LOW-CONFIDENCE "
                f"analyst-triage signal only - it is NOT evidence of "
                f"malicious command-and-control, attacker infrastructure, "
                f"or compromise on its own. Many legitimate services "
                f"(CDNs, cloud APIs, software updates, telemetry) can "
                f"appear rare within a single capture. No external "
                f"reputation lookup was performed."
            ),
            evidence_packet_indices=[],
        )
