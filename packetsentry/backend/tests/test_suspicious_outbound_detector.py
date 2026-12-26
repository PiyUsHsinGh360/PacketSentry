"""
Tests for app.detection.detectors.suspicious_outbound.SuspiciousOutboundDetector.

Uses synthetic FlowFeatures/FeatureSet - never real PCAPs, never
Scapy, never live traffic, never any external network/reputation
call (there is nothing in this detector that could make one).

"External" destination fixtures deliberately avoid the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24):
Python's `ipaddress.IPv4Address.is_private` (used by the detector's
`_is_private` helper) correctly classifies those as non-public/
reserved, same as RFC 1918 - they were never meant to represent real
internet destinations. Using them here would test a false scenario, so
these fixtures use the 5.101.0.0/16 range instead - a real, globally-
routable, not-reserved-for-documentation block with no special meaning
to this test suite, purely a synthetic stand-in for "some external IP".
"""
from app.detection import DetectionEngine, DetectorConfig, DetectorRegistry, FeatureSet
from app.detection.detectors.suspicious_outbound import (
    RARE_DESTINATION_COUNT_THRESHOLD_KEY,
    RARE_PORT_COUNT_THRESHOLD_KEY,
    REQUIRED_SIGNAL_COUNT_KEY,
    SuspiciousOutboundDetector,
)
from app.features.feature_model import FlowFeatures
from app.normalization.packet_model import NetworkProtocol, TransportProtocol

INTERNAL = "192.168.1.10"
INTERNAL_B = "192.168.1.11"
INTERNAL_DST = "192.168.1.20"


def _flow(src_ip, dst_ip, dst_port, start, index, protocol=TransportProtocol.TCP):
    return FlowFeatures(
        flow_key=f"IPV4|{protocol.value}|{src_ip}:{40000 + index}|{dst_ip}:{dst_port}|{start}|{index}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000 + index,
        dst_port=dst_port,
        start_time=start,
        end_time=start + 0.5,
        duration_seconds=0.5,
        total_packet_count=10,
        total_byte_count=1000,
        forward_packet_count=5,
        reverse_packet_count=5,
        forward_byte_count=500,
        reverse_byte_count=500,
    )


def _run(flows, config_params=None):
    detector = SuspiciousOutboundDetector()
    config = DetectorConfig(parameters=config_params or {})
    return detector.detect(FeatureSet(flow_features=flows), config)


def test_empty_input_produces_no_detection():
    assert _run([]) == []


def test_common_repeated_https_destinations_do_not_trigger():
    # A busy, normal browsing capture: 30 flows spread across 10
    # distinct external IPs, all on port 443. Neither any single
    # destination (3 each) nor the port (30 total) is rare.
    flows = [
        _flow(INTERNAL, f"93.184.216.{i % 10}", 443, i * 1.0, i)
        for i in range(30)
    ]
    assert _run(flows) == []


def test_rare_destination_and_port_triggers():
    flows = [_flow(INTERNAL, "5.101.1.55", 31337, 0.0, 0)]
    detections = _run(flows)
    assert len(detections) == 1
    assert set(detections[0].observed_metrics["triggered_signals"]) == {"rare_destination", "rare_port"}


def test_internal_to_internal_traffic_is_ignored():
    flows = [_flow(INTERNAL, INTERNAL_DST, 22, 0.0, 0)]
    assert _run(flows) == []


def test_external_to_external_traffic_is_ignored():
    # Neither endpoint is an internal/private host - not "outbound
    # from an internal host", so it's out of scope for this detector.
    flows = [_flow("5.101.1.1", "5.101.1.2", 443, 0.0, 0)]
    assert _run(flows) == []


def test_rare_outlier_amid_common_cdn_traffic_is_isolated():
    common = [_flow(INTERNAL, "93.184.216.34", 443, i * 1.0, i) for i in range(20)]
    rare = [_flow(INTERNAL, "5.101.2.9", 4444, 20.0, 20)]
    detections = _run(common + rare)
    assert len(detections) == 1
    assert detections[0].affected_hosts[1] == "5.101.2.9"


def test_common_port_but_new_destination_can_still_trigger_via_rare_destination_signal():
    # Port 443 is common overall, but THIS specific destination only
    # appears once - the rare_destination signal alone (1 of 2
    # required by default) is enough.
    common = [_flow(INTERNAL, "93.184.216.34", 443, i * 1.0, i) for i in range(20)]
    single_new = [_flow(INTERNAL, "5.101.1.9", 443, 20.0, 20)]
    detections = _run(common + single_new)
    assert len(detections) == 1
    assert detections[0].observed_metrics["triggered_signals"] == ["rare_destination"]
    assert detections[0].observed_metrics["port_total_capture_count"] == 21


def test_required_signal_count_override_requires_both_signals():
    common = [_flow(INTERNAL, "93.184.216.34", 443, i * 1.0, i) for i in range(20)]
    single_new = [_flow(INTERNAL, "5.101.1.9", 443, 20.0, 20)]
    flows = common + single_new
    baseline = _run(flows)
    assert len(baseline) == 1  # rare_destination alone is enough by default
    stricter = _run(flows, config_params={REQUIRED_SIGNAL_COUNT_KEY: 2})
    assert stricter == []  # rare_port signal is not present (port is common)


def test_rare_destination_threshold_override_changes_behavior():
    # Internal-to-internal noise flows inflate the capture-wide count
    # for port 9999 above the default rare-port threshold, WITHOUT
    # themselves being eligible (internal->internal is out of scope) -
    # this isolates the rare_destination signal from rare_port.
    noise = [_flow(INTERNAL, INTERNAL_DST, 9999, i * 1.0, i) for i in range(5)]
    target = [_flow(INTERNAL, "5.101.1.77", 9999, 100.0 + i, 100 + i) for i in range(3)]
    flows = noise + target
    # Default threshold is 2 - 3 occurrences is not "rare" by default,
    # and rare_port is also false (port count is 8, above default 3).
    assert _run(flows) == []
    detections = _run(flows, config_params={RARE_DESTINATION_COUNT_THRESHOLD_KEY: 3})
    assert len(detections) == 1
    assert detections[0].observed_metrics["triggered_signals"] == ["rare_destination"]


def test_rare_port_threshold_override_changes_behavior():
    flows = [_flow(INTERNAL, f"5.101.1.{i}", 9999, i * 1.0, i) for i in range(5)]
    # Default rare_port threshold is 3 - port used 5 times is not rare by default,
    # and each destination only appears once (rare_destination IS true by default,
    # so this alone already triggers). Verify port-specific signal behavior directly.
    baseline = _run(flows)
    assert len(baseline) == 5  # each is its own rare-destination group
    for d in baseline:
        assert "rare_port" not in d.observed_metrics["triggered_signals"]
    loosened = _run(flows, config_params={RARE_PORT_COUNT_THRESHOLD_KEY: 5})
    assert all("rare_port" in d.observed_metrics["triggered_signals"] for d in loosened)


def test_multiple_source_hosts_evaluated_independently():
    flows_a = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    flows_b = [_flow(INTERNAL_B, "5.101.1.2", 8888, 0.0, 100)]
    detections = _run(flows_a + flows_b)
    assert len(detections) == 2
    sources = {d.affected_hosts[0] for d in detections}
    assert sources == {INTERNAL, INTERNAL_B}


def test_repeated_destination_across_group_produces_one_detection():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, i * 1.0, i) for i in range(2)]
    detections = _run(flows)
    assert len(detections) == 1  # not 2
    assert detections[0].observed_metrics["flow_count"] == 2


def test_evidence_flow_keys_preserved():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    detections = _run(flows)
    assert set(detections[0].affected_flow_keys) == {f.flow_key for f in flows}


def test_explanation_does_not_overclaim_and_contains_observed_values():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    explanation = _run(flows)[0].explanation
    assert INTERNAL in explanation
    assert "5.101.1.1" in explanation
    assert "not evidence of malicious" in explanation.lower()
    assert "no external reputation lookup" in explanation.lower()
    assert "malicious ip" not in explanation.lower()
    assert "confirmed c2" not in explanation.lower()


def test_no_fabricated_confidence():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    assert _run(flows)[0].confidence is None


def test_no_fabricated_severity():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    assert not hasattr(_run(flows)[0], "severity")


def test_no_att_and_ck_field_present():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    detection = _run(flows)[0]
    assert not hasattr(detection, "attack_technique")
    assert not hasattr(detection, "mitre_attck")


def test_malformed_ip_handled_safely():
    # A malformed dst_ip fails the is_private() check safely (treated
    # as not-private/"external" rather than raising) - this must not
    # crash the detector either way.
    flow = _flow(INTERNAL, "not-an-ip", 9999, 0.0, 0)
    _run([flow])  # must not raise
    flow2 = _flow("not-an-ip", "5.101.1.1", 9999, 0.0, 0)
    assert _run([flow2]) == []  # malformed src_ip is not private -> not "internal" -> excluded


def test_deterministic_output():
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    result_a = _run(flows)
    result_b = _run(flows)
    assert [d.model_dump() for d in result_a] == [d.model_dump() for d in result_b]


def test_registers_with_detector_registry():
    registry = DetectorRegistry()
    registry.register(SuspiciousOutboundDetector())
    assert "suspicious_outbound" in registry
    assert registry.get("suspicious_outbound").metadata.category == "outbound_communication"


def test_detection_engine_integration():
    registry = DetectorRegistry()
    registry.register(SuspiciousOutboundDetector())
    engine = DetectionEngine(registry)
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    result = engine.run(FeatureSet(flow_features=flows))
    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "suspicious_outbound"
    assert result.errors == []


def test_detector_can_be_disabled_via_engine():
    registry = DetectorRegistry()
    registry.register(SuspiciousOutboundDetector())
    engine = DetectionEngine(registry, configs={"suspicious_outbound": DetectorConfig(enabled=False)})
    flows = [_flow(INTERNAL, "5.101.1.1", 9999, 0.0, 0)]
    result = engine.run(FeatureSet(flow_features=flows))
    assert result.detections == []
