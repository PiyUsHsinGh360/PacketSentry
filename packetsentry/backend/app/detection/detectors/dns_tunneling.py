"""
DNS Tunneling Detector (Stage 8).

Identifies DNS query behavior CONSISTENT WITH possible data tunneling
over DNS: a combination of unusually long and/or high-entropy query
names, sent in high volume, with high uniqueness (mostly distinct
subdomains rather than repeated lookups), concentrated under one
parent domain from one source host within an observation window. This
NEVER claims "this is DNS tunneling" - only that the observed pattern
is consistent with possible tunneling, with the exact evidence that
triggered it. See docs/DETECTION_CATALOG.md for the full honest
rationale, false-positive discussion, and limitations.

Consumes app.features.FlowFeatures only (via the Stage 6 FeatureSet
contract) - never Scapy, never raw packets, never Flow internals
directly. Only `FlowFeatures.dns_query_names` (Stage 8's small,
generic Flow/FlowFeatures addition - see docs/DECISION_LOG.md) and the
existing `src_ip`/`dst_ip`/`start_time`/`transport_protocol` fields are
used. Character-level statistics (entropy, length) are computed using
the generic, detector-independent helpers in
`app.features.text_features` - not detector-only logic.

Grouping and windowing follow the same detector-specific, per-group
pattern as Stage 7's PortScanDetector (see ADR-017): flows are grouped
by (source host, naive parent domain), then bucketed into fixed-width
windows anchored to that group's own earliest observed query -
deliberately not app.features.extract_window_features(), for the same
reason ADR-017 gives (that function windows the whole capture
globally and would mix unrelated hosts/domains together).
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from typing import NamedTuple, Optional

from app.detection.detector_base import (
    Detector,
    DetectorConfig,
    DetectorMetadata,
    FeatureSet,
    RawDetection,
)
from app.features.feature_model import FlowFeatures
from app.features.text_features import shannon_entropy
from app.normalization.packet_model import TransportProtocol

# --- configuration keys and heuristic defaults ---
#
# These are practical starting heuristics, not empirically validated
# or "universally correct" security boundaries - see
# docs/DETECTION_CATALOG.md for the honest rationale. Every value is
# read from DetectorConfig.parameters with these as fallback defaults,
# never hardcoded inline in the logic below.

SUSPICIOUS_QUERY_LENGTH_THRESHOLD_KEY = "suspicious_query_length_threshold"
SUSPICIOUS_QUERY_LENGTH_THRESHOLD_DEFAULT = 45  # characters in the full query name

ENTROPY_THRESHOLD_KEY = "entropy_threshold"
ENTROPY_THRESHOLD_DEFAULT = 3.5  # bits/char (Shannon entropy - see text_features.shannon_entropy)

QUERY_COUNT_THRESHOLD_KEY = "query_count_threshold"
QUERY_COUNT_THRESHOLD_DEFAULT = 30  # queries to the same parent domain within one window

UNIQUE_QUERY_RATIO_THRESHOLD_KEY = "unique_query_ratio_threshold"
UNIQUE_QUERY_RATIO_THRESHOLD_DEFAULT = 0.8  # unique query names / total queries in the window

REQUIRED_SIGNAL_COUNT_KEY = "required_signal_count"
REQUIRED_SIGNAL_COUNT_DEFAULT = 3  # out of the 4 signals below - see _evaluate_group_window

WINDOW_SECONDS_KEY = "window_seconds"
# Falls back to Settings.feature_window_seconds when not overridden in
# DetectorConfig.parameters (see _resolve_window_seconds below) - same
# pattern as Stage 7's PortScanDetector.

# Not configurable (deliberately kept out of the configuration surface
# per docs/DETECTION_CATALOG.md - "keep the minimum useful config").
# A hard floor on how many queries a (source, parent-domain, window)
# group must contain before signals are even evaluated. Without this,
# a window with only 1-2 distinct queries can trivially satisfy the
# "high uniqueness" signal (ratio is 1.0 whenever nothing repeats,
# which is guaranteed at very small counts) and combine with
# long/high-entropy to reach the required signal count on a single
# unusual-but-explainable query - exactly the "one long domain != DNS
# tunnel" mistake this detector must not make. This floor is
# independent of, and lower than, QUERY_COUNT_THRESHOLD_DEFAULT (which
# is the actual "high volume" signal threshold).
_MIN_EVALUABLE_QUERY_COUNT = 5


class _DnsQueryEvent(NamedTuple):
    """One (query name, source flow) observation, unpacked from
    FlowFeatures.dns_query_names for grouping/windowing. Not exposed
    outside this module."""

    src_ip: str
    dst_ip: str
    query_name: str
    timestamp: float
    flow_key: str


def _resolve_window_seconds(config: DetectorConfig) -> float:
    override = config.parameters.get(WINDOW_SECONDS_KEY)
    if override is not None:
        return float(override)
    from app.config import get_settings

    return get_settings().feature_window_seconds


def _parent_domain(query_name: str) -> str:
    """
    Naive parent-domain extraction: the last two dot-separated labels
    of the query name, lowercased (e.g. "a.b.example.com" ->
    "example.com"). Deliberately simple and deterministic - does NOT
    use a public-suffix list, so multi-part public suffixes (e.g.
    "co.uk", "com.au") are grouped by their last two labels only
    (e.g. "example.co.uk" -> "co.uk", not "example.co.uk"). This is a
    documented limitation (see docs/DETECTION_CATALOG.md), not a
    silent bug - it means such domains group more coarsely than
    ideal, not incorrectly per se.
    """
    labels = [label for label in query_name.strip(".").lower().split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels) if labels else query_name.lower()
    return ".".join(labels[-2:])


def _extract_events(flows: list[FlowFeatures]) -> list[_DnsQueryEvent]:
    events: list[_DnsQueryEvent] = []
    for flow in flows:
        if flow.transport_protocol != TransportProtocol.UDP:
            continue
        if not flow.dns_query_names:
            continue
        for name in flow.dns_query_names:
            events.append(
                _DnsQueryEvent(
                    src_ip=flow.src_ip,
                    dst_ip=flow.dst_ip,
                    query_name=name,
                    # FlowFeatures carries no per-query timestamp, only
                    # the flow's own start_time - every query observed
                    # within the same flow shares that timestamp. This
                    # is a documented limitation of grouping at the
                    # Flow level, not a fabricated per-query value.
                    timestamp=flow.start_time,
                    flow_key=flow.flow_key,
                )
            )
    return events


def _bucket_by_window(
    events: list[_DnsQueryEvent], window_seconds: float
) -> dict[int, list[_DnsQueryEvent]]:
    """Group events into fixed-width windows anchored to the minimum
    timestamp within THIS group - same rationale as PortScanDetector's
    _bucket_by_window (ADR-017)."""
    if not events:
        return {}
    t0 = min(e.timestamp for e in events)
    buckets: dict[int, list[_DnsQueryEvent]] = defaultdict(list)
    for event in events:
        index = int((event.timestamp - t0) // window_seconds) if window_seconds > 0 else 0
        buckets[index].append(event)
    return buckets


class DnsTunnelingDetector(Detector):
    """Multi-signal heuristic detector for DNS behavior consistent with
    possible tunneling over DNS."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="dns_tunneling",
            display_name="DNS Tunneling",
            category="dns_behavior",
            description=(
                "Flags DNS query behavior consistent with POSSIBLE data "
                "tunneling over DNS: a combination of long and/or "
                "high-entropy query names, sent in high volume with high "
                "uniqueness, concentrated under one parent domain from one "
                "source host within an observation window. Requires "
                "multiple simultaneous signals - never a single metric "
                "alone - and never claims this is confirmed tunneling, only "
                "that the pattern is consistent with it."
            ),
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        events = _extract_events(features.flow_features)
        if not events:
            return []

        window_seconds = _resolve_window_seconds(config)
        length_threshold = int(
            config.parameters.get(
                SUSPICIOUS_QUERY_LENGTH_THRESHOLD_KEY, SUSPICIOUS_QUERY_LENGTH_THRESHOLD_DEFAULT
            )
        )
        entropy_threshold = float(
            config.parameters.get(ENTROPY_THRESHOLD_KEY, ENTROPY_THRESHOLD_DEFAULT)
        )
        volume_threshold = int(
            config.parameters.get(QUERY_COUNT_THRESHOLD_KEY, QUERY_COUNT_THRESHOLD_DEFAULT)
        )
        uniqueness_threshold = float(
            config.parameters.get(
                UNIQUE_QUERY_RATIO_THRESHOLD_KEY, UNIQUE_QUERY_RATIO_THRESHOLD_DEFAULT
            )
        )
        required_signal_count = int(
            config.parameters.get(REQUIRED_SIGNAL_COUNT_KEY, REQUIRED_SIGNAL_COUNT_DEFAULT)
        )

        groups: dict[tuple[str, str], list[_DnsQueryEvent]] = defaultdict(list)
        for event in events:
            groups[(event.src_ip, _parent_domain(event.query_name))].append(event)

        thresholds = {
            "length_threshold": length_threshold,
            "entropy_threshold": entropy_threshold,
            "volume_threshold": volume_threshold,
            "uniqueness_threshold": uniqueness_threshold,
            "required_signal_count": required_signal_count,
        }

        detections: list[RawDetection] = []
        for (src_ip, parent_domain), group_events in groups.items():
            for window_events in _bucket_by_window(group_events, window_seconds).values():
                detection = self._evaluate_group_window(
                    src_ip, parent_domain, window_events, window_seconds, thresholds
                )
                if detection is not None:
                    detections.append(detection)
        return detections

    def _evaluate_group_window(
        self,
        src_ip: str,
        parent_domain: str,
        window_events: list[_DnsQueryEvent],
        window_seconds: float,
        thresholds: dict,
    ) -> Optional[RawDetection]:
        query_names = [e.query_name for e in window_events]
        unique_query_names = sorted(set(query_names))

        query_count = len(query_names)
        if query_count < _MIN_EVALUABLE_QUERY_COUNT:
            return None

        unique_query_count = len(unique_query_names)
        uniqueness_ratio = unique_query_count / query_count if query_count > 0 else None

        lengths = [len(name) for name in query_names]
        max_length = max(lengths)
        average_length = statistics.mean(lengths)

        # Entropy is computed once per DISTINCT query name (not once per
        # occurrence) so a single repeated query can't inflate the
        # apparent entropy signal by sheer repetition count.
        entropies = [shannon_entropy(name) for name in unique_query_names]
        max_entropy = max(entropies) if entropies else 0.0
        average_entropy = statistics.mean(entropies) if entropies else 0.0

        suspicious_query_count = sum(
            1
            for name in unique_query_names
            if len(name) >= thresholds["length_threshold"]
            or shannon_entropy(name) >= thresholds["entropy_threshold"]
        )

        signal_long_queries = max_length >= thresholds["length_threshold"]
        signal_high_entropy = max_entropy >= thresholds["entropy_threshold"]
        signal_high_volume = query_count >= thresholds["volume_threshold"]
        signal_high_uniqueness = (
            uniqueness_ratio is not None and uniqueness_ratio >= thresholds["uniqueness_threshold"]
        )

        triggered_signals = [
            name
            for name, present in (
                ("long_queries", signal_long_queries),
                ("high_entropy", signal_high_entropy),
                ("high_query_volume", signal_high_volume),
                ("high_query_uniqueness", signal_high_uniqueness),
            )
            if present
        ]

        if len(triggered_signals) < thresholds["required_signal_count"]:
            return None

        window_start = min(e.timestamp for e in window_events)
        affected_flow_keys = sorted({e.flow_key for e in window_events})
        destination_hosts = sorted({e.dst_ip for e in window_events})

        return RawDetection(
            detector_id=self.metadata.detector_id,
            observed_at=window_start,
            affected_flow_keys=affected_flow_keys,
            affected_hosts=[src_ip, *destination_hosts],
            observed_metrics={
                "parent_domain": parent_domain,
                "query_count": query_count,
                "unique_query_count": unique_query_count,
                "uniqueness_ratio": uniqueness_ratio,
                "average_query_length": average_length,
                "max_query_length": max_length,
                "average_entropy_bits_per_char": average_entropy,
                "max_entropy_bits_per_char": max_entropy,
                "suspicious_query_count": suspicious_query_count,
                "window_seconds": window_seconds,
                "triggered_signals": triggered_signals,
            },
            triggering_conditions={
                SUSPICIOUS_QUERY_LENGTH_THRESHOLD_KEY: thresholds["length_threshold"],
                ENTROPY_THRESHOLD_KEY: thresholds["entropy_threshold"],
                QUERY_COUNT_THRESHOLD_KEY: thresholds["volume_threshold"],
                UNIQUE_QUERY_RATIO_THRESHOLD_KEY: thresholds["uniqueness_threshold"],
                REQUIRED_SIGNAL_COUNT_KEY: thresholds["required_signal_count"],
            },
            explanation=(
                f"Source {src_ip} sent {query_count} DNS queries "
                f"({unique_query_count} unique) under parent domain "
                f"'{parent_domain}' within a {window_seconds:.0f}-second "
                f"observation window. {len(triggered_signals)} of 4 "
                f"suspicious signals were present ({', '.join(triggered_signals)}): "
                f"max query length {max_length} chars, max entropy "
                f"{max_entropy:.2f} bits/char (configured threshold "
                f"{thresholds['entropy_threshold']:.2f}). This is behavior "
                f"CONSISTENT WITH POSSIBLE DNS tunneling - it is not "
                f"confirmation, and legitimate CDNs, cloud services, or "
                f"telemetry systems can also produce long/high-entropy/"
                f"high-volume DNS names."
            ),
            evidence_packet_indices=[],
        )
