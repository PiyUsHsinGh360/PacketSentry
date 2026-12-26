"""
Tests for app.detection.detectors.beaconing.BeaconingDetector.

Uses synthetic FlowFeatures/FeatureSet - never real PCAPs, never
Scapy, never real/live traffic. All timing fixtures use fixed,
deterministic numbers (never Python's `random` module).

Every scenario below was independently cross-checked with a pure
standard-library reimplementation of the detector's signal logic
before being encoded as a test (see the Stage 9 development log) - the
exact numbers here are not guesses.
"""
from app.detection import DetectionEngine, DetectorConfig, DetectorRegistry, FeatureSet
from app.detection.detectors.beaconing import (
    BeaconingDetector,
    MAX_INTERVAL_CV_KEY,
    MAX_INTERVAL_JITTER_RATIO_KEY,
    MAX_PACKET_COUNT_CV_KEY,
    MINIMUM_DURATION_SECONDS_KEY,
    MINIMUM_OBSERVATIONS_KEY,
    REQUIRED_SIGNAL_COUNT_KEY,
)
from app.features.feature_model import FlowFeatures
from app.normalization.packet_model import NetworkProtocol, TransportProtocol

CLIENT = "192.168.1.50"
SERVER = "10.0.0.50"
SERVER_B = "10.0.0.60"


def _flow(src_ip, dst_ip, dst_port, protocol, start, index, packet_count=4):
    return FlowFeatures(
        flow_key=f"IPV4|{protocol.value}|{src_ip}:{40000 + index}|{dst_ip}:{dst_port}|{start}|{index}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000 + index,
        dst_port=dst_port,
        start_time=start,
        end_time=start + 0.05,
        duration_seconds=0.05,
        total_packet_count=packet_count,
        total_byte_count=packet_count * 100,
        forward_packet_count=max(packet_count // 2, 1),
        reverse_packet_count=max(packet_count // 2, 1),
        forward_byte_count=packet_count * 50,
        reverse_byte_count=packet_count * 50,
    )


def _beacon_group(
    count,
    interval=60.0,
    dst_port=443,
    protocol=TransportProtocol.TCP,
    dst_ip=SERVER,
    src_ip=CLIENT,
    start=1000.0,
    packet_count=4,
    offsets=None,
    index_offset=0,
):
    """`offsets`, if given, is added to each nominal timestamp -
    `offsets=[0, 1, -1, 3, -2, ...]` produces jitter around the regular
    `interval`-spaced schedule."""
    times = [start + i * interval for i in range(count)]
    if offsets:
        times = [t + o for t, o in zip(times, offsets)]
    return [
        _flow(src_ip, dst_ip, dst_port, protocol, t, index_offset + i, packet_count=packet_count)
        for i, t in enumerate(times)
    ]


def _tcp_flow(src_ip, dst_ip, dst_port=443, start=100.0, index=0):
    return _flow(src_ip, dst_ip, dst_port, TransportProtocol.TCP, start, index)


def _run(flows, config_params=None):
    detector = BeaconingDetector()
    config = DetectorConfig(parameters=config_params or {})
    return detector.detect(FeatureSet(flow_features=flows), config)


# 1. Empty feature input -> no detection
def test_no_traffic_produces_no_detection():
    assert _run([]) == []


# 2. One connection -> no detection
def test_single_connection_does_not_trigger():
    assert _run([_tcp_flow(CLIENT, SERVER)]) == []


# 3. Insufficient observations (one below the default minimum of 6) -> no detection
def test_five_observations_below_default_minimum_does_not_trigger():
    flows = _beacon_group(5, interval=60.0)
    assert _run(flows) == []


# 4. Insufficient intervals is the same gate as insufficient observations
def test_two_observations_does_not_trigger():
    flows = _beacon_group(2, interval=60.0)
    assert _run(flows) == []


# 5. Highly irregular traffic -> no detection
def test_highly_irregular_traffic_does_not_trigger():
    times = [0.0, 10.0, 410.0, 420.0, 1000.0, 1005.0, 2000.0, 2400.0]
    flows = [_flow(CLIENT, SERVER, 443, TransportProtocol.TCP, t, i) for i, t in enumerate(times)]
    assert _run(flows) == []


# 6. Stable destination + low-variance timing -> detection
def test_regular_beaconing_triggers_detection():
    flows = _beacon_group(10, interval=60.0)
    detections = _run(flows)
    assert len(detections) == 1
    metrics = detections[0].observed_metrics
    assert metrics["observation_count"] == 10
    assert metrics["interval_count"] == 9
    assert metrics["median_interval_seconds"] == 60.0
    assert metrics["interval_coefficient_of_variation"] == 0.0
    assert set(metrics["triggered_signals"]) == {
        "low_interval_variance",
        "bounded_jitter",
        "consistent_traffic_shape",
    }


# 7. Small jitter around a regular interval -> detection
def test_small_jitter_within_tolerance_triggers_detection():
    offsets = [0, 1, -1, 2, -2, 1, -1, 0, 2, -3]
    flows = _beacon_group(10, interval=60.0, offsets=offsets)
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["interval_coefficient_of_variation"] < 0.1


# 8. Jitter beyond the configured tolerance -> no detection
def test_excessive_jitter_does_not_trigger():
    times = [0.0, 10.0, 410.0, 420.0, 820.0, 830.0, 1230.0, 1240.0]
    flows = [_flow(CLIENT, SERVER, 443, TransportProtocol.TCP, t, i) for i, t in enumerate(times)]
    assert _run(flows) == []


# 9. "NTP-like" traffic modeled realistically: a resolver/client that
#    rotates across several different servers, so any ONE destination
#    only receives a handful of queries - insufficient observations
#    per group is the actual real-world distinguishing factor here.
def test_ntp_like_server_rotation_does_not_trigger_per_destination():
    servers = ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    flows = []
    for i in range(9):
        flows.append(_flow(CLIENT, servers[i % 3], 123, TransportProtocol.UDP, i * 64.0, i))
    # Only 3 observations land on any single server - below the default minimum of 6.
    assert _run(flows) == []


# Documented limitation: a single, fixed-destination heartbeat that IS
# extremely regular and sustained (e.g. a monitoring agent with a
# hardcoded collector address) is NOT distinguishable from a beacon
# using PCAP metadata alone, and the detector does not claim otherwise
# - see docs/DETECTION_CATALOG.md's Limitations section. This test
# documents that behavior explicitly rather than hiding it.
def test_highly_regular_single_destination_traffic_can_trigger_and_this_is_documented():
    flows = _beacon_group(10, interval=64.0, dst_port=123, protocol=TransportProtocol.UDP)
    detections = _run(flows)
    assert len(detections) == 1  # documented, not a bug


# 10. API polling across multiple unrelated endpoints -> no detection
#     for any single destination (too few observations per group)
def test_api_polling_across_multiple_endpoints_does_not_trigger():
    endpoints = [f"198.51.100.{n}" for n in range(1, 6)]
    flows = []
    for i in range(20):
        flows.append(_flow(CLIENT, endpoints[i % 5], 443, TransportProtocol.TCP, i * 15.0, i))
    assert _run(flows) == []


# 11. Short periodic burst -> no detection (insufficient duration)
def test_short_burst_below_minimum_duration_does_not_trigger():
    flows = _beacon_group(6, interval=10.0)  # 6 obs, but only 50s span
    assert _run(flows) == []


# 12. Stable destination but unstable timing -> no detection
def test_stable_destination_unstable_timing_does_not_trigger():
    times = [0.0, 20.0, 300.0, 305.0, 900.0, 910.0, 911.0]
    flows = [_flow(CLIENT, SERVER, 443, TransportProtocol.TCP, t, i) for i, t in enumerate(times)]
    assert _run(flows) == []


# 13. Stable port but insufficient observations -> no detection
def test_stable_port_insufficient_observations_does_not_trigger():
    flows = _beacon_group(3, interval=60.0)
    assert _run(flows) == []


# 14. TCP periodic traffic -> detection
def test_tcp_periodic_traffic_triggers():
    flows = _beacon_group(8, interval=45.0, protocol=TransportProtocol.TCP)
    assert len(_run(flows)) == 1


# 15. UDP periodic traffic -> detection
def test_udp_periodic_traffic_triggers():
    flows = _beacon_group(8, interval=30.0, dst_port=53, protocol=TransportProtocol.UDP)
    assert len(_run(flows)) == 1


# 16. Multiple destination groups evaluated separately
def test_multiple_destination_groups_are_separated():
    group_a = _beacon_group(10, interval=60.0, dst_ip=SERVER, index_offset=0)
    group_b = _beacon_group(10, interval=30.0, dst_ip=SERVER_B, index_offset=100)
    detections = _run(group_a + group_b)
    assert len(detections) == 2
    destinations = {d.affected_hosts[1] for d in detections}
    assert destinations == {SERVER, SERVER_B}


# 17. Multiple source hosts evaluated separately
def test_multiple_source_hosts_are_separated():
    group_a = _beacon_group(10, interval=60.0, src_ip=CLIENT, index_offset=0)
    group_b = _beacon_group(10, interval=60.0, src_ip="192.168.1.99", index_offset=100)
    detections = _run(group_a + group_b)
    assert len(detections) == 2
    sources = {d.affected_hosts[0] for d in detections}
    assert sources == {CLIENT, "192.168.1.99"}


# 18. Reverse-direction traffic does not corrupt the outbound timing sequence
def test_reverse_direction_flows_do_not_merge_into_forward_sequence():
    forward = _beacon_group(10, interval=60.0, src_ip=CLIENT, dst_ip=SERVER, index_offset=0)
    # A handful of reverse-direction flows (server-initiated) - a
    # different group key entirely (src/dst swapped), so must not
    # affect the forward group's interval sequence or count.
    reverse = [
        _flow(SERVER, CLIENT, 51000 + i, TransportProtocol.TCP, 1500.0 + i * 5, 900 + i)
        for i in range(3)
    ]
    detections = _run(forward + reverse)
    assert len(detections) == 1
    assert detections[0].observed_metrics["observation_count"] == 10


# 19/20. Duplicate flows do not produce duplicate detections
def test_beacon_group_produces_one_detection_not_one_per_connection():
    flows = _beacon_group(30, interval=20.0)
    detections = _run(flows)
    assert len(detections) == 1  # not 30


# 21/22/23. Exact threshold boundary (minimum_observations)
def test_observation_count_one_below_minimum_does_not_trigger():
    flows = _beacon_group(5, interval=40.0)  # duration = 4*40 = 160s, also below 180 duration gate
    assert _run(flows) == []


def test_observation_count_exactly_at_minimum_triggers():
    # 6 observations spaced 36s apart -> duration exactly 180s (both gates satisfied at the boundary)
    flows = _beacon_group(6, interval=36.0)
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["observation_count"] == 6


def test_observation_count_one_above_minimum_triggers():
    flows = _beacon_group(7, interval=36.0)
    assert len(_run(flows)) == 1


# Duration boundary: one second under the minimum -> no detection
def test_duration_one_second_under_minimum_does_not_trigger():
    offsets_178_9 = [0.0, 35.8, 71.6, 107.4, 143.2, 179.0]  # span 179.0s < 180.0s
    flows = [
        _flow(CLIENT, SERVER, 443, TransportProtocol.TCP, 1000.0 + t, i)
        for i, t in enumerate(offsets_178_9)
    ]
    assert _run(flows) == []


# 24. Configuration override changes behavior predictably
def test_minimum_observations_override_changes_behavior():
    flows = _beacon_group(4, interval=60.0)
    assert _run(flows) == []  # default minimum is 6
    detections = _run(flows, config_params={MINIMUM_OBSERVATIONS_KEY: 4})
    assert len(detections) == 1


def test_minimum_duration_override_changes_behavior():
    flows = _beacon_group(6, interval=10.0)  # 50s span
    assert _run(flows) == []  # default minimum duration is 180s
    detections = _run(flows, config_params={MINIMUM_DURATION_SECONDS_KEY: 30.0})
    assert len(detections) == 1


def test_max_interval_cv_override_changes_behavior():
    offsets = [0, 5, -5, 8, -8, 6, -6, 0, 7, -4]
    flows = _beacon_group(10, interval=60.0, offsets=offsets)
    baseline = _run(flows)
    assert len(baseline) == 1  # already within default 0.5 CV tolerance
    tightened = _run(flows, config_params={MAX_INTERVAL_CV_KEY: 0.0001})
    if tightened:
        assert "low_interval_variance" not in tightened[0].observed_metrics["triggered_signals"]


def test_max_interval_jitter_ratio_override_changes_behavior():
    flows = _beacon_group(10, interval=60.0)
    detections = _run(flows, config_params={MAX_INTERVAL_JITTER_RATIO_KEY: 0.0})
    # Perfectly regular intervals still satisfy a zero-tolerance jitter bound.
    assert len(detections) == 1
    assert "bounded_jitter" in detections[0].observed_metrics["triggered_signals"]


def test_max_packet_count_cv_override_changes_behavior():
    flows = _beacon_group(10, interval=60.0, packet_count=4)
    # Manually vary packet counts to break the traffic-shape signal
    varied_counts = [1, 20, 2, 25, 1, 30, 3, 22, 2, 28]
    for f, count in zip(flows, varied_counts):
        f.total_packet_count = count
    detections = _run(flows)
    assert len(detections) == 1  # cv + jitter still satisfy the requirement (2 of 3)
    assert "consistent_traffic_shape" not in detections[0].observed_metrics["triggered_signals"]
    loosened = _run(flows, config_params={MAX_PACKET_COUNT_CV_KEY: 999.0})
    assert "consistent_traffic_shape" in loosened[0].observed_metrics["triggered_signals"]


def test_required_signal_count_override_changes_behavior():
    # Regular timing but wildly varying packet counts (shape signal
    # false) - cv+jitter alone (2 of 3) already meets the default
    # requirement; raising the requirement to 3 should remove it.
    flows = _beacon_group(10, interval=60.0)
    varied_counts = [1, 20, 2, 25, 1, 30, 3, 22, 2, 28]
    for f, count in zip(flows, varied_counts):
        f.total_packet_count = count
    assert len(_run(flows)) == 1
    stricter = _run(flows, config_params={REQUIRED_SIGNAL_COUNT_KEY: 3})
    assert stricter == []


# 25. Evidence references preserved
def test_affected_flow_keys_are_preserved():
    flows = _beacon_group(10, interval=60.0)
    detections = _run(flows)
    assert set(detections[0].affected_flow_keys) == {f.flow_key for f in flows}


# 26. Explanation contains actual observed timing values
def test_explanation_contains_observed_values():
    flows = _beacon_group(10, interval=60.0)
    explanation = _run(flows)[0].explanation
    assert CLIENT in explanation
    assert SERVER in explanation
    assert "10" in explanation
    assert "consistent with" in explanation.lower()
    assert "does not establish malicious intent" in explanation


# 27. Deterministic repeated execution
def test_detection_output_is_deterministic():
    flows = _beacon_group(10, interval=60.0)
    result_a = _run(flows)
    result_b = _run(flows)
    assert [d.model_dump() for d in result_a] == [d.model_dump() for d in result_b]


# 28. Detector registry integration
def test_registers_with_detector_registry():
    registry = DetectorRegistry()
    registry.register(BeaconingDetector())
    assert "beaconing" in registry
    assert registry.get("beaconing").metadata.category == "periodic_communication"


# 29. DetectionEngine integration
def test_detection_engine_executes_beaconing_detector():
    registry = DetectorRegistry()
    registry.register(BeaconingDetector())
    engine = DetectionEngine(registry)

    flows = _beacon_group(10, interval=60.0)
    result = engine.run(FeatureSet(flow_features=flows))

    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "beaconing"
    assert result.errors == []


def test_detector_can_be_disabled_via_engine():
    registry = DetectorRegistry()
    registry.register(BeaconingDetector())
    configs = {"beaconing": DetectorConfig(enabled=False)}
    engine = DetectionEngine(registry, configs=configs)

    flows = _beacon_group(10, interval=60.0)
    result = engine.run(FeatureSet(flow_features=flows))

    assert result.detections == []


# 30. No fabricated confidence
def test_detection_does_not_fabricate_confidence():
    flows = _beacon_group(10, interval=60.0)
    assert _run(flows)[0].confidence is None


# 31. No fabricated severity
def test_detection_does_not_fabricate_severity():
    flows = _beacon_group(10, interval=60.0)
    assert not hasattr(_run(flows)[0], "severity")


def test_evidence_packet_indices_is_empty_not_fabricated():
    flows = _beacon_group(10, interval=60.0)
    assert _run(flows)[0].evidence_packet_indices == []


# 32. Missing/invalid timing data handled safely
def test_icmp_flows_are_ignored_entirely():
    # ICMP flows have no dst_port - excluded deliberately (ADR-019),
    # not silently mishandled.
    flows = [
        FlowFeatures(
            flow_key=f"IPV4|ICMP|{CLIENT}|{SERVER}|{100.0 + i}|{i}",
            ip_version=NetworkProtocol.IPV4,
            transport_protocol=TransportProtocol.ICMP,
            src_ip=CLIENT,
            dst_ip=SERVER,
            src_port=None,
            dst_port=None,
            start_time=100.0 + i * 60.0,
            end_time=100.0 + i * 60.0 + 0.01,
            duration_seconds=0.01,
            total_packet_count=2,
            total_byte_count=100,
            forward_packet_count=1,
            reverse_packet_count=1,
            forward_byte_count=50,
            reverse_byte_count=50,
        )
        for i in range(10)
    ]
    assert _run(flows) == []


def test_zero_duration_single_flow_is_safe():
    # A degenerate case: many flows that all share the exact same
    # start_time (zero duration span) - must not divide by zero.
    flows = [_flow(CLIENT, SERVER, 443, TransportProtocol.TCP, 100.0, i) for i in range(8)]
    assert _run(flows) == []  # duration is 0.0, below the minimum


def test_identical_timestamps_mixed_with_real_ones_is_safe():
    times = [100.0, 100.0, 100.0, 160.0, 220.0, 280.0, 340.0]
    flows = [_flow(CLIENT, SERVER, 443, TransportProtocol.TCP, t, i) for i, t in enumerate(times)]
    # Should not raise - either detects or doesn't, but must be safe.
    _run(flows)


# Mixed regular + irregular observations (one large outlier interval
# breaks the pattern even though most intervals are regular)
def test_mostly_regular_with_one_large_outlier_does_not_trigger():
    times = [0.0, 60.0, 120.0, 180.0, 240.0, 300.0, 900.0]
    flows = [_flow(CLIENT, SERVER, 443, TransportProtocol.TCP, t, i) for i, t in enumerate(times)]
    assert _run(flows) == []


# Different protocol/port combinations to the same destination stay separated
def test_different_ports_to_same_destination_are_separated():
    port_a = _beacon_group(10, interval=60.0, dst_port=443, index_offset=0)
    port_b = _beacon_group(10, interval=45.0, dst_port=8443, index_offset=100)
    detections = _run(port_a + port_b)
    assert len(detections) == 2
    ports = {d.observed_metrics["destination_port"] for d in detections}
    assert ports == {443, 8443}


def test_same_port_different_protocol_are_separated():
    tcp_group = _beacon_group(10, interval=60.0, dst_port=53, protocol=TransportProtocol.TCP, index_offset=0)
    udp_group = _beacon_group(10, interval=30.0, dst_port=53, protocol=TransportProtocol.UDP, index_offset=100)
    detections = _run(tcp_group + udp_group)
    assert len(detections) == 2
    protocols = {d.observed_metrics["transport_protocol"] for d in detections}
    assert protocols == {"TCP", "UDP"}
