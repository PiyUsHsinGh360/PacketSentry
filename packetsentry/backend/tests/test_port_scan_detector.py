"""
Tests for app.detection.detectors.port_scan.PortScanDetector.

Uses synthetic FlowFeatures/FeatureSet - never real PCAPs or Scapy.
"""
from app.detection import DetectionEngine, DetectorConfig, DetectorRegistry, FeatureSet
from app.detection.detectors.port_scan import (
    HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_KEY,
    VERTICAL_UNIQUE_PORTS_THRESHOLD_KEY,
    PortScanDetector,
)
from app.normalization.packet_model import NetworkProtocol, TransportProtocol
from app.features.feature_model import FlowFeatures

SCANNER = "192.168.1.50"
TARGET = "10.0.0.5"


def _flow(src_ip, dst_ip, dst_port, start=100.0, transport=TransportProtocol.TCP, src_port=None):
    return FlowFeatures(
        flow_key=f"IPV4|{transport.value}|{src_ip}:{src_port or 40000}|{dst_ip}:{dst_port}|{start}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=transport,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port or 40000,
        dst_port=dst_port,
        start_time=start,
        end_time=start + 0.5,
        duration_seconds=0.5,
        total_packet_count=2,
        total_byte_count=120,
        forward_packet_count=2,
        reverse_packet_count=0,
        forward_byte_count=120,
        reverse_byte_count=0,
    )


def _icmp_flow(src_ip, dst_ip, start=100.0):
    return FlowFeatures(
        flow_key=f"IPV4|ICMP|{src_ip}|{dst_ip}|{start}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.ICMP,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=None,
        dst_port=None,
        start_time=start,
        end_time=start + 0.1,
        duration_seconds=0.1,
        total_packet_count=1,
        total_byte_count=60,
        forward_packet_count=1,
        reverse_packet_count=0,
        forward_byte_count=60,
        reverse_byte_count=0,
    )


def _run(flows, config_params=None):
    detector = PortScanDetector()
    config = DetectorConfig(parameters=config_params or {})
    return detector.detect(FeatureSet(flow_features=flows), config)


# 1. No traffic
def test_no_traffic_produces_no_detection():
    assert _run([]) == []


# 2. Normal single connection
def test_single_connection_produces_no_detection():
    flows = [_flow(SCANNER, TARGET, 443)]
    assert _run(flows) == []


# 3. Below-threshold vertical scan
def test_below_threshold_vertical_scan_produces_no_detection():
    # default threshold is 20; use 19 distinct ports
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(19)]
    assert _run(flows) == []


# 4. Exactly-threshold vertical scan
def test_exactly_threshold_vertical_scan_triggers():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["unique_destination_ports"] == 20


# 5. Above-threshold vertical scan
def test_above_threshold_vertical_scan_triggers():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(30)]
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["unique_destination_ports"] == 30
    assert detections[0].observed_metrics["scan_type"] == "vertical"


# 6. Horizontal scan
def test_horizontal_scan_triggers():
    flows = [_flow(SCANNER, f"10.0.0.{i}", 445, start=100.0 + i) for i in range(15)]
    detections = _run(flows)
    horizontal = [d for d in detections if d.observed_metrics.get("scan_type") == "horizontal"]
    assert len(horizontal) == 1
    assert horizontal[0].observed_metrics["unique_destination_hosts"] == 15
    assert horizontal[0].observed_metrics["destination_port"] == 445


# 7. Multiple unrelated destinations -> correct grouping (separate detections)
def test_multiple_unrelated_vertical_scan_targets_produce_separate_detections():
    flows_a = [_flow(SCANNER, "10.0.0.1", 1000 + i, start=100.0 + i) for i in range(20)]
    flows_b = [_flow(SCANNER, "10.0.0.2", 1000 + i, start=100.0 + i) for i in range(20)]
    detections = _run(flows_a + flows_b)
    vertical = [d for d in detections if d.observed_metrics.get("scan_type") == "vertical"]
    assert len(vertical) == 2
    targets = {d.affected_hosts[1] for d in vertical}
    assert targets == {"10.0.0.1", "10.0.0.2"}


# 8. Multiple source hosts -> correct separation
def test_multiple_source_hosts_are_separated():
    flows_a = [_flow("192.168.1.10", TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    flows_b = [_flow("192.168.1.11", TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    detections = _run(flows_a + flows_b)
    vertical = [d for d in detections if d.observed_metrics.get("scan_type") == "vertical"]
    assert len(vertical) == 2
    sources = {d.affected_hosts[0] for d in vertical}
    assert sources == {"192.168.1.10", "192.168.1.11"}


# 9. TCP flows still detected regardless of flags (no SYN-only requirement)
def test_tcp_scan_is_detected_without_requiring_specific_flags():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i, transport=TransportProtocol.TCP) for i in range(20)]
    assert len(_run(flows)) == 1


# 10. TCP normal traffic (small number of ports) -> no false positive
def test_ordinary_web_traffic_does_not_trigger():
    flows = [
        _flow(SCANNER, TARGET, 80, start=100.0),
        _flow(SCANNER, TARGET, 443, start=101.0),
        _flow(SCANNER, TARGET, 443, start=105.0),
    ]
    assert _run(flows) == []


# 11. UDP scan behavior
def test_udp_vertical_scan_triggers():
    flows = [
        _flow(SCANNER, TARGET, 1000 + i, start=100.0 + i, transport=TransportProtocol.UDP)
        for i in range(20)
    ]
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["scan_type"] == "vertical"


# 12. ICMP traffic never becomes a port scan
def test_icmp_traffic_is_excluded_entirely():
    flows = [_icmp_flow(SCANNER, TARGET, start=100.0 + i) for i in range(30)]
    assert _run(flows) == []


# 13. Duplicate flows do not create duplicate detections
def test_scan_pattern_produces_one_detection_not_one_per_flow():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(25)]
    detections = _run(flows)
    assert len(detections) == 1  # not 25


# 14. Flow references are preserved
def test_affected_flow_keys_are_preserved():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    detections = _run(flows)
    assert set(detections[0].affected_flow_keys) == {f.flow_key for f in flows}


# 15. Packet references: honestly empty, not fabricated (FlowFeatures carries no packet indices)
def test_evidence_packet_indices_is_empty_not_fabricated():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    detections = _run(flows)
    assert detections[0].evidence_packet_indices == []


# 16 & 24. Deterministic output
def test_detection_output_is_deterministic():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    result_a = _run(flows)
    result_b = _run(flows)
    assert [d.model_dump() for d in result_a] == [d.model_dump() for d in result_b]


# 17. Configuration override changes behavior predictably
def test_configuration_override_changes_threshold_behavior():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(10)]
    # Default threshold (20) -> no detection
    assert _run(flows) == []
    # Lowered threshold -> detection fires
    detections = _run(flows, config_params={VERTICAL_UNIQUE_PORTS_THRESHOLD_KEY: 5})
    assert len(detections) == 1
    assert detections[0].triggering_conditions[VERTICAL_UNIQUE_PORTS_THRESHOLD_KEY] == 5


def test_horizontal_threshold_override():
    flows = [_flow(SCANNER, f"10.0.0.{i}", 445, start=100.0 + i) for i in range(6)]
    assert _run(flows) == []
    detections = _run(flows, config_params={HORIZONTAL_UNIQUE_HOSTS_THRESHOLD_KEY: 5})
    assert len(detections) == 1


# 18. Empty/partial feature inputs handled safely
def test_empty_feature_set_is_safe():
    assert _run([]) == []


def test_feature_set_with_only_non_scannable_flows_is_safe():
    assert _run([_icmp_flow(SCANNER, TARGET)]) == []


# 19. Explanation contains actual observed values
def test_explanation_contains_observed_values():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    explanation = _run(flows)[0].explanation
    assert SCANNER in explanation
    assert TARGET in explanation
    assert "20" in explanation


# 20. No fabricated confidence/severity
def test_detection_does_not_fabricate_confidence():
    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    assert _run(flows)[0].confidence is None


# 21. Registry integration
def test_registers_with_detector_registry():
    registry = DetectorRegistry()
    registry.register(PortScanDetector())
    assert "port_scan" in registry
    assert registry.get("port_scan").metadata.category == "network_scanning"


# 22. DetectionEngine integration
def test_detection_engine_executes_port_scan_detector():
    registry = DetectorRegistry()
    registry.register(PortScanDetector())
    engine = DetectionEngine(registry)

    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    result = engine.run(FeatureSet(flow_features=flows))

    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "port_scan"
    assert result.errors == []


# 23. Detector can be disabled via the engine
def test_detector_can_be_disabled_via_engine():
    registry = DetectorRegistry()
    registry.register(PortScanDetector())
    configs = {"port_scan": DetectorConfig(enabled=False)}
    engine = DetectionEngine(registry, configs=configs)

    flows = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(20)]
    result = engine.run(FeatureSet(flow_features=flows))

    assert result.detections == []


# Additional false-positive control tests


def test_repeated_connections_to_same_port_do_not_trigger():
    flows = [_flow(SCANNER, TARGET, 443, start=100.0 + i) for i in range(25)]
    assert _run(flows) == []  # only 1 unique port, regardless of flow count


def test_monitoring_like_traffic_below_threshold_does_not_trigger():
    # A monitoring tool probing a handful of well-known ports - stays
    # well under the default threshold.
    common_ports = [22, 80, 443, 3306, 5432]
    flows = [_flow(SCANNER, TARGET, p, start=100.0 + i) for i, p in enumerate(common_ports)]
    assert _run(flows) == []


def test_scan_outside_shared_window_does_not_merge_across_widely_separated_time():
    # Same source/destination, but split into two well-separated
    # bursts of 10 ports each (default window 60s) - neither burst
    # alone reaches the threshold of 20.
    burst_1 = [_flow(SCANNER, TARGET, 1000 + i, start=100.0 + i) for i in range(10)]
    burst_2 = [_flow(SCANNER, TARGET, 2000 + i, start=1000.0 + i) for i in range(10)]
    assert _run(burst_1 + burst_2) == []
