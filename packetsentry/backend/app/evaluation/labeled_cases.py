"""
Built-in labeled corpus (Stage 16).

Two cases per detector: one designed to trigger it (positive) at its
CURRENT default configuration, and one designed not to (a true
negative / benign scenario). These mirror the same
`FlowFeatures`/`ArpObservation`-construction pattern every detector's
own test file already uses (synthetic objects, never a real PCAP) -
this module builds fresh instances of existing models, it does not
duplicate them or any detection logic.

These cases exist to exercise `evaluate_detectors()` itself and give a
real, non-trivial starting report - they are NOT a claim of
statistically rigorous precision/recall validation. Genuinely
validating detector thresholds needs a much larger, more diverse
corpus (ideally from real or realistic traffic) - explicitly out of
scope for this stage. See docs/DECISION_LOG.md ADR-027.
"""
from __future__ import annotations

from app.detection.detector_base import FeatureSet
from app.evaluation.evaluation_model import LabeledCase
from app.features.feature_model import ArpObservation, FlowFeatures
from app.normalization.packet_model import NetworkProtocol, TransportProtocol


def _flow(
    flow_key: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int | None,
    start_time: float,
    transport: TransportProtocol = TransportProtocol.TCP,
    total_packet_count: int = 4,
    duration_seconds: float = 1.0,
    dns_query_names: list[str] | None = None,
) -> FlowFeatures:
    """Shared builder for a minimal, valid FlowFeatures - every field
    a real detector might read is given a sensible, explicit default;
    only the fields each case actually cares about are overridden."""
    return FlowFeatures(
        flow_key=flow_key,
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=transport,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000,
        dst_port=dst_port,
        start_time=start_time,
        end_time=start_time + duration_seconds,
        duration_seconds=duration_seconds,
        total_packet_count=total_packet_count,
        total_byte_count=total_packet_count * 100,
        forward_packet_count=total_packet_count,
        reverse_packet_count=0,
        forward_byte_count=total_packet_count * 100,
        reverse_byte_count=0,
        dns_query_names=dns_query_names or [],
        dns_query_count=len(dns_query_names) if dns_query_names else 0,
    )


# --- Port Scan (default: 20 unique ports vertical) ---

def _port_scan_positive() -> LabeledCase:
    flows = [
        _flow(f"scan-{i}", "10.0.0.5", "10.0.0.9", 1000 + i, start_time=0.0)
        for i in range(25)
    ]
    return LabeledCase(
        name="port_scan_vertical_positive",
        description="One source contacts 25 distinct ports on one destination within one window.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset({"port_scan"}),
    )


def _port_scan_negative() -> LabeledCase:
    flows = [_flow("normal-1", "10.0.0.5", "10.0.0.9", 443, start_time=0.0)]
    return LabeledCase(
        name="port_scan_negative_single_connection",
        description="A single ordinary HTTPS connection - far below the port-scan threshold.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


def _port_scan_negative_boundary() -> LabeledCase:
    # 19 unique ports - one below the vertical threshold (20).
    flows = [
        _flow(f"scan-boundary-{i}", "10.0.0.6", "10.0.0.11", 2000 + i, start_time=0.0)
        for i in range(19)
    ]
    return LabeledCase(
        name="port_scan_negative_just_below_threshold",
        description="One source contacts 19 distinct ports - one below the vertical scan threshold.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


# --- DNS Tunneling (default: 3 of 4 signals, e.g. long+high-entropy+volume) ---

def _dns_tunneling_positive() -> LabeledCase:
    # 30 distinct, long, high-entropy query names under one parent
    # domain, one per flow, all within one window -> long_queries,
    # high_entropy, high_query_volume, and high_query_uniqueness all
    # fire (4 of 4, well above the required 3).
    hex_prefixes = [f"{i:08x}{i:08x}{i:08x}{i:08x}{i:08x}{i:08x}" for i in range(30)]
    flows = [
        _flow(
            f"dns-{i}",
            "10.0.0.5",
            "8.8.8.8",
            53,
            start_time=float(i),
            transport=TransportProtocol.UDP,
            dns_query_names=[f"{prefix}.evil-tunnel.example"],
        )
        for i, prefix in enumerate(hex_prefixes)
    ]
    return LabeledCase(
        name="dns_tunneling_positive",
        description="30 distinct long, high-entropy DNS queries under one parent domain in one window.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset({"dns_tunneling"}),
    )


def _dns_tunneling_negative_ordinary_lookups() -> LabeledCase:
    flows = [
        _flow(
            f"dns-normal-{i}",
            "10.0.0.5",
            "8.8.8.8",
            53,
            start_time=float(i),
            transport=TransportProtocol.UDP,
            dns_query_names=["www.example.com"],
        )
        # 6, not 3: suspicious_outbound's rare-port signal is
        # inclusive (<=3 occurrences of a port counts as rare) - this
        # case must clearly exceed that threshold too, since it is
        # ALSO a negative case for suspicious_outbound below (an
        # internal->external flow triggers that detector's own
        # eligibility gate regardless of which detector this case was
        # primarily designed for).
        for i in range(6)
    ]
    return LabeledCase(
        name="dns_tunneling_negative_ordinary_lookups",
        description="A handful of ordinary, short, repeated DNS lookups.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


def _dns_tunneling_negative_low_volume_long_queries() -> LabeledCase:
    # Long + high-entropy query names (2 of 4 signals) - but repeated
    # across only 5 distinct names over 10 queries (uniqueness ratio
    # 0.5, below the 0.8 threshold) and well under the 30-query volume
    # threshold, so only 2 of the required 3 signals fire.
    distinct_names = [f"{'a1b2c3d4' * 8}{i}.suspicious-but-quiet.example" for i in range(5)]
    flows = [
        _flow(
            f"dns-lowvol-{i}",
            "10.0.0.15",
            "8.8.8.8",
            53,
            start_time=float(i),
            transport=TransportProtocol.UDP,
            dns_query_names=[distinct_names[i % len(distinct_names)]],
        )
        for i in range(10)
    ]
    return LabeledCase(
        name="dns_tunneling_negative_low_volume_long_queries",
        description="10 long, high-entropy DNS queries repeated across only 5 names - below the volume and uniqueness thresholds.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


# --- Beaconing (default: >=6 obs, >=180s span, 2 of 3 signals) ---

def _beaconing_positive() -> LabeledCase:
    # Perfectly regular 30s interval, 8 observations spanning 210s,
    # identical packet counts each time.
    flows = [
        _flow(
            f"beacon-{i}",
            "10.0.0.5",
            "203.0.113.10",
            443,
            start_time=float(i * 30),
            total_packet_count=4,
        )
        for i in range(8)
    ]
    return LabeledCase(
        name="beaconing_positive",
        description="8 connections to the same destination/port at a perfectly regular 30s interval over 210s.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset({"beaconing"}),
    )


def _beaconing_negative() -> LabeledCase:
    flows = [
        _flow("beacon-negative-1", "10.0.0.5", "203.0.113.10", 443, start_time=0.0),
        _flow("beacon-negative-2", "10.0.0.5", "203.0.113.10", 443, start_time=5.0),
    ]
    return LabeledCase(
        name="beaconing_negative_too_few_observations",
        description="Only 2 connections - below the minimum-observations gate.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


def _beaconing_negative_irregular_interval() -> LabeledCase:
    # Passes both hard gates (6 observations, 210s span) but the
    # intervals are wildly irregular and packet counts vary a lot -
    # all 3 signals should fail.
    offsets = [0.0, 15.0, 90.0, 100.0, 205.0, 210.0]
    packet_counts = [2, 20, 3, 18, 4, 22]
    flows = [
        _flow(
            f"beacon-irregular-{i}",
            "10.0.0.16",
            "203.0.113.20",
            443,
            start_time=offset,
            total_packet_count=packet_counts[i],
        )
        for i, offset in enumerate(offsets)
    ]
    return LabeledCase(
        name="beaconing_negative_irregular_interval",
        description="6 connections over 210s (passes the hard gates) but with highly irregular timing/size - no regularity signal fires.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


# --- Brute Force (default: >=8 attempts, auth port, short+consistent) ---

def _brute_force_positive() -> LabeledCase:
    flows = [
        _flow(
            f"bf-{i}",
            "10.0.0.7",
            "10.0.0.20",
            22,
            start_time=float(i * 2),
            duration_seconds=1.0,
            total_packet_count=4,
        )
        for i in range(10)
    ]
    return LabeledCase(
        name="brute_force_positive",
        description="10 short, consistent connection attempts to SSH (port 22) within one burst.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset({"brute_force"}),
    )


def _brute_force_negative() -> LabeledCase:
    flows = [
        _flow("bf-negative-1", "10.0.0.7", "10.0.0.20", 22, start_time=0.0, duration_seconds=120.0)
    ]
    return LabeledCase(
        name="brute_force_negative_single_long_session",
        description="A single, long-lived SSH session - not a burst of short attempts.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


def _brute_force_negative_boundary() -> LabeledCase:
    # 7 short attempts within one 60s burst window - one below the
    # minimum_attempts threshold (8).
    flows = [
        _flow(
            f"bf-boundary-{i}",
            "10.0.0.17",
            "10.0.0.21",
            22,
            start_time=float(i * 2),
            duration_seconds=1.0,
            total_packet_count=4,
        )
        for i in range(7)
    ]
    return LabeledCase(
        name="brute_force_negative_just_below_threshold",
        description="7 short SSH connection attempts in one burst - one below the minimum-attempts threshold.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


# --- Suspicious Outbound (default: rare dest <=2, rare port <=3, 1 of 2 signals) ---

def _suspicious_outbound_positive() -> LabeledCase:
    flows = [_flow("sus-1", "10.0.0.5", "93.184.216.34", 6667, start_time=0.0)]
    return LabeledCase(
        name="suspicious_outbound_positive",
        description="A single internal-to-external flow to a destination/port seen nowhere else in the capture.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset({"suspicious_outbound"}),
    )


def _suspicious_outbound_negative() -> LabeledCase:
    # Same destination/port repeated many times -> not rare by either
    # signal.
    flows = [
        _flow(f"sus-negative-{i}", "10.0.0.5", "93.184.216.34", 443, start_time=float(i))
        for i in range(10)
    ]
    return LabeledCase(
        name="suspicious_outbound_negative_common_destination",
        description="10 flows to the same well-established external destination/port - not rare.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


def _suspicious_outbound_negative_boundary() -> LabeledCase:
    # Exactly 4 flows to the same destination/port - one above BOTH
    # rarity thresholds (rare_destination<=2, rare_port<=3), so
    # neither signal fires.
    flows = [
        _flow(f"sus-boundary-{i}", "10.0.0.18", "198.51.100.7", 8443, start_time=float(i))
        for i in range(4)
    ]
    return LabeledCase(
        name="suspicious_outbound_negative_just_above_rarity_thresholds",
        description="4 flows to the same destination/port - one above both rarity thresholds.",
        feature_set=FeatureSet(flow_features=flows),
        expected_positive_detector_ids=frozenset(),
    )


# --- ARP Spoofing (default: >=2 distinct MACs, >=3 observations, 1 of 2 signals) ---

def _arp_spoofing_positive() -> LabeledCase:
    observations = [
        ArpObservation(
            timestamp=float(i),
            packet_index=i,
            operation=1,
            sender_ip="10.0.0.1",
            sender_mac="aa:aa:aa:aa:aa:aa" if i % 2 == 0 else "bb:bb:bb:bb:bb:bb",
        )
        for i in range(4)
    ]
    return LabeledCase(
        name="arp_spoofing_positive",
        description="One IP address alternately claimed by two different MAC addresses within seconds.",
        feature_set=FeatureSet(arp_observations=observations),
        expected_positive_detector_ids=frozenset({"arp_spoofing"}),
    )


def _arp_spoofing_negative() -> LabeledCase:
    observations = [
        ArpObservation(
            timestamp=float(i),
            packet_index=i,
            operation=1,
            sender_ip="10.0.0.1",
            sender_mac="aa:aa:aa:aa:aa:aa",
        )
        for i in range(4)
    ]
    return LabeledCase(
        name="arp_spoofing_negative_consistent_mapping",
        description="One IP consistently mapped to the same single MAC address - no conflict.",
        feature_set=FeatureSet(arp_observations=observations),
        expected_positive_detector_ids=frozenset(),
    )


def _arp_spoofing_negative_boundary() -> LabeledCase:
    # 2 distinct MACs for one IP, but only 2 total observations - one
    # below the minimum_mapping_observations gate (3).
    observations = [
        ArpObservation(
            timestamp=0.0,
            packet_index=0,
            operation=1,
            sender_ip="10.0.0.2",
            sender_mac="cc:cc:cc:cc:cc:cc",
        ),
        ArpObservation(
            timestamp=1.0,
            packet_index=1,
            operation=1,
            sender_ip="10.0.0.2",
            sender_mac="dd:dd:dd:dd:dd:dd",
        ),
    ]
    return LabeledCase(
        name="arp_spoofing_negative_too_few_observations",
        description="2 distinct MACs for one IP but only 2 observations - one below the minimum-observations gate.",
        feature_set=FeatureSet(arp_observations=observations),
        expected_positive_detector_ids=frozenset(),
    )


def build_default_corpus() -> list[LabeledCase]:
    """
    The full built-in labeled corpus: for each of the six registered
    detectors, an obvious positive, an obvious negative, and a
    near-threshold/adversarial negative that passes close to (or
    just misses) the detector's own real gate/signal thresholds -
    a meaningful QA measurement rather than a trivial one.
    """
    return [
        _port_scan_positive(),
        _port_scan_negative(),
        _port_scan_negative_boundary(),
        _dns_tunneling_positive(),
        _dns_tunneling_negative_ordinary_lookups(),
        _dns_tunneling_negative_low_volume_long_queries(),
        _beaconing_positive(),
        _beaconing_negative(),
        _beaconing_negative_irregular_interval(),
        _brute_force_positive(),
        _brute_force_negative(),
        _brute_force_negative_boundary(),
        _suspicious_outbound_positive(),
        _suspicious_outbound_negative(),
        _suspicious_outbound_negative_boundary(),
        _arp_spoofing_positive(),
        _arp_spoofing_negative(),
        _arp_spoofing_negative_boundary(),
    ]