"""
Tests for app.detection.detectors.brute_force.BruteForceDetector.

Uses synthetic FlowFeatures/FeatureSet - never real PCAPs, never
Scapy, never live traffic, never a real network connection. Every
scenario was independently cross-checked with a pure-Python
reimplementation of the signal logic before being written.
"""
from app.detection import DetectionEngine, DetectorConfig, DetectorRegistry, FeatureSet
from app.detection.detectors.brute_force import (
    AUTH_PORTS_KEY,
    BruteForceDetector,
    MAX_AVERAGE_SESSION_SECONDS_KEY,
    MINIMUM_ATTEMPTS_KEY,
    OBSERVATION_WINDOW_SECONDS_KEY,
)
from app.features.feature_model import FlowFeatures
from app.normalization.packet_model import NetworkProtocol, TransportProtocol

CLIENT = "192.168.1.50"
SERVER = "10.0.0.50"


def _flow(src_ip, dst_ip, dst_port, start, index, duration=0.5, packet_count=6, protocol=TransportProtocol.TCP):
    return FlowFeatures(
        flow_key=f"IPV4|{protocol.value}|{src_ip}:{40000 + index}|{dst_ip}:{dst_port}|{start}|{index}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000 + index,
        dst_port=dst_port,
        start_time=start,
        end_time=start + duration,
        duration_seconds=duration,
        total_packet_count=packet_count,
        total_byte_count=packet_count * 60,
        forward_packet_count=max(packet_count // 2, 1),
        reverse_packet_count=max(packet_count // 2, 1),
        forward_byte_count=packet_count * 30,
        reverse_byte_count=packet_count * 30,
    )


def _attempt_burst(count, dst_port=22, interval=5.0, start=1000.0, duration=0.5, packet_count=6, src_ip=CLIENT, dst_ip=SERVER):
    return [
        _flow(src_ip, dst_ip, dst_port, start + i * interval, i, duration=duration, packet_count=packet_count)
        for i in range(count)
    ]


def _run(flows, config_params=None):
    detector = BruteForceDetector()
    config = DetectorConfig(parameters=config_params or {})
    return detector.detect(FeatureSet(flow_features=flows), config)


def test_empty_input_produces_no_detection():
    assert _run([]) == []


def test_single_connection_does_not_trigger():
    assert _run([_flow(CLIENT, SERVER, 22, 0.0, 0)]) == []


def test_below_minimum_attempts_does_not_trigger():
    flows = _attempt_burst(7)  # default minimum is 8
    assert _run(flows) == []


def test_exact_minimum_attempts_triggers():
    flows = _attempt_burst(8)
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["attempt_count"] == 8


def test_above_minimum_attempts_triggers():
    flows = _attempt_burst(9)
    assert len(_run(flows)) == 1


def test_non_authentication_port_is_ignored():
    flows = _attempt_burst(20, dst_port=8080)  # not in the default auth-port list
    assert _run(flows) == []


def test_authentication_port_override_changes_behavior():
    flows = _attempt_burst(20, dst_port=8080)
    assert _run(flows) == []
    detections = _run(flows, config_params={AUTH_PORTS_KEY: [8080]})
    assert len(detections) == 1


def test_udp_traffic_is_ignored():
    flows = _attempt_burst(20, dst_port=22)
    for f in flows:
        f.transport_protocol = TransportProtocol.UDP
    assert _run(flows) == []


def test_normal_long_admin_session_does_not_trigger():
    # Few, long-lived, high-packet-count interactive sessions - not a
    # burst, and each session looks nothing like a quick auth attempt.
    flows = [
        _flow(CLIENT, SERVER, 22, 0.0, 0, duration=1800.0, packet_count=500),
        _flow(CLIENT, SERVER, 22, 2000.0, 1, duration=1200.0, packet_count=400),
        _flow(CLIENT, SERVER, 22, 4000.0, 2, duration=900.0, packet_count=300),
    ]
    assert _run(flows) == []


def test_reconnects_with_long_variable_sessions_do_not_trigger():
    # Enough attempts to pass the count gate, but long average duration
    # AND highly variable packet counts - fails both secondary signals.
    durations = [45.0] * 10
    packet_counts = [10, 500, 15, 800, 20, 600, 5, 900, 12, 700]
    flows = [
        _flow(CLIENT, SERVER, 22, i * 6.0, i, duration=durations[i], packet_count=packet_counts[i])
        for i in range(10)
    ]
    assert _run(flows) == []


def test_short_uniform_burst_triggers_with_both_signals():
    flows = _attempt_burst(10, duration=0.5, packet_count=6)
    detections = _run(flows)
    assert len(detections) == 1
    signals = detections[0].observed_metrics["triggered_signals"]
    assert "short_sessions" in signals
    assert "consistent_connection_shape" in signals


def test_multiple_targets_remain_separate():
    group_a = _attempt_burst(10, dst_ip="10.0.0.50")
    group_b = [
        _flow(CLIENT, "10.0.0.60", 22, 1000.0 + i * 5.0, 100 + i, duration=0.5, packet_count=6)
        for i in range(10)
    ]
    detections = _run(group_a + group_b)
    assert len(detections) == 2
    destinations = {d.affected_hosts[1] for d in detections}
    assert destinations == {"10.0.0.50", "10.0.0.60"}


def test_multiple_source_hosts_remain_separate():
    group_a = _attempt_burst(10, src_ip=CLIENT)
    group_b = [
        _flow("192.168.1.99", SERVER, 22, 1000.0 + i * 5.0, 200 + i, duration=0.5, packet_count=6)
        for i in range(10)
    ]
    detections = _run(group_a + group_b)
    assert len(detections) == 2


def test_bursts_outside_shared_window_are_separate_detections():
    burst_1 = _attempt_burst(8, start=0.0, interval=5.0)
    burst_2 = _attempt_burst(8, start=10000.0, interval=5.0, dst_ip=SERVER)
    for i, f in enumerate(burst_2):
        f.flow_key = f"burst2-{i}"
    detections = _run(burst_1 + burst_2)
    assert len(detections) == 2


def test_window_override_changes_behavior():
    # 8 attempts each 70s apart - every gap (70s) exceeds the default
    # 60s gap tolerance, so under gap-based clustering each attempt is
    # its own isolated 1-attempt cluster and none reach the count gate.
    flows = _attempt_burst(8, interval=70.0)
    assert _run(flows) == []
    # Raising the gap tolerance to 100s reconnects all 8 into one cluster.
    detections = _run(flows, config_params={OBSERVATION_WINDOW_SECONDS_KEY: 100.0})
    assert len(detections) == 1
    assert detections[0].observed_metrics["attempt_count"] == 8


def test_max_average_session_seconds_override_changes_behavior():
    flows = _attempt_burst(10, duration=10.0)  # longer than default 5s threshold
    baseline = _run(flows)
    # shape signal likely still true (uniform packet counts), so baseline may already trigger;
    # verify the short_sessions signal specifically is absent by default and present once loosened.
    if baseline:
        assert "short_sessions" not in baseline[0].observed_metrics["triggered_signals"]
    loosened = _run(flows, config_params={MAX_AVERAGE_SESSION_SECONDS_KEY: 20.0})
    assert len(loosened) == 1
    assert "short_sessions" in loosened[0].observed_metrics["triggered_signals"]


def test_minimum_attempts_override_changes_behavior():
    flows = _attempt_burst(4)
    assert _run(flows) == []
    detections = _run(flows, config_params={MINIMUM_ATTEMPTS_KEY: 4})
    assert len(detections) == 1


def test_evidence_flow_keys_preserved():
    flows = _attempt_burst(10)
    detections = _run(flows)
    assert set(detections[0].affected_flow_keys) == {f.flow_key for f in flows}


def test_explanation_contains_observed_values():
    flows = _attempt_burst(10)
    explanation = _run(flows)[0].explanation
    assert CLIENT in explanation
    assert SERVER in explanation
    assert "10" in explanation
    assert "does not inspect payload" in explanation


def test_no_fabricated_confidence():
    flows = _attempt_burst(10)
    assert _run(flows)[0].confidence is None


def test_no_fabricated_severity():
    flows = _attempt_burst(10)
    assert not hasattr(_run(flows)[0], "severity")


def test_evidence_packet_indices_honestly_empty():
    flows = _attempt_burst(10)
    assert _run(flows)[0].evidence_packet_indices == []


def test_deterministic_output():
    flows = _attempt_burst(10)
    result_a = _run(flows)
    result_b = _run(flows)
    assert [d.model_dump() for d in result_a] == [d.model_dump() for d in result_b]


def test_registers_with_detector_registry():
    registry = DetectorRegistry()
    registry.register(BruteForceDetector())
    assert "brute_force" in registry
    assert registry.get("brute_force").metadata.category == "credential_access"


def test_detection_engine_integration():
    registry = DetectorRegistry()
    registry.register(BruteForceDetector())
    engine = DetectionEngine(registry)
    flows = _attempt_burst(10)
    result = engine.run(FeatureSet(flow_features=flows))
    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "brute_force"
    assert result.errors == []


def test_detector_can_be_disabled_via_engine():
    registry = DetectorRegistry()
    registry.register(BruteForceDetector())
    engine = DetectionEngine(registry, configs={"brute_force": DetectorConfig(enabled=False)})
    flows = _attempt_burst(10)
    result = engine.run(FeatureSet(flow_features=flows))
    assert result.detections == []


def test_scan_burst_produces_one_detection_not_one_per_connection():
    flows = _attempt_burst(30)
    detections = _run(flows)
    assert len(detections) == 1  # not 30
