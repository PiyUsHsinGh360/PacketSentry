"""
Tests for app.detection.detectors.arp_spoofing.ArpSpoofingDetector.

Uses synthetic ArpObservation/FeatureSet objects - never real PCAPs,
never Scapy, never live traffic.
"""
from app.detection import DetectionEngine, DetectorConfig, DetectorRegistry, FeatureSet
from app.detection.detectors.arp_spoofing import (
    ArpSpoofingDetector,
    MINIMUM_MAPPING_OBSERVATIONS_KEY,
    RAPID_CHANGE_WINDOW_SECONDS_KEY,
    REPEATED_CONFLICT_THRESHOLD_KEY,
    REQUIRED_SIGNAL_COUNT_KEY,
)
from app.features.feature_model import ArpObservation

MAC_A = "aa:aa:aa:aa:aa:aa"
MAC_B = "bb:bb:bb:bb:bb:bb"
MAC_C = "cc:cc:cc:cc:cc:cc"


def _obs(ip, mac, ts, index, operation=2, target_ip=None, target_mac=None, is_gratuitous=False):
    return ArpObservation(
        timestamp=ts,
        packet_index=index,
        operation=operation,
        sender_ip=ip,
        sender_mac=mac,
        target_ip=target_ip,
        target_mac=target_mac,
        is_gratuitous=is_gratuitous,
    )


def _run(observations, config_params=None):
    detector = ArpSpoofingDetector()
    config = DetectorConfig(parameters=config_params or {})
    return detector.detect(FeatureSet(arp_observations=observations), config)


def test_empty_arp_traffic_produces_no_detection():
    assert _run([]) == []


def test_normal_one_to_one_mapping_does_not_trigger():
    obs = [_obs("192.168.1.1", MAC_A, t, i) for i, t in enumerate([0.0, 10.0, 20.0])]
    assert _run(obs) == []


def test_repeated_same_mapping_does_not_trigger():
    obs = [_obs("192.168.1.1", MAC_A, t, i) for i, t in enumerate([float(x) for x in range(10)])]
    assert _run(obs) == []


def test_conflicting_mapping_with_rapid_change_triggers():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    detections = _run(obs)
    assert len(detections) == 1
    metrics = detections[0].observed_metrics
    assert metrics["distinct_mac_count"] == 2
    assert set(metrics["observed_macs"]) == {MAC_A, MAC_B}
    assert "rapid_change" in metrics["triggered_signals"]


def test_conflicting_mapping_below_minimum_observations_does_not_trigger():
    obs = [_obs("192.168.1.5", MAC_A, 0.0, 0), _obs("192.168.1.5", MAC_B, 5.0, 1)]
    assert _run(obs) == []  # only 2 total observations, default minimum is 3


def test_legitimate_slow_dhcp_change_does_not_trigger():
    # Same MAC repeated, then a single change many hours later - not
    # rapid, and total count (3) is below the repeated-conflict bar (4).
    obs = [
        _obs("192.168.1.9", MAC_A, 0.0, 0),
        _obs("192.168.1.9", MAC_A, 100.0, 1),
        _obs("192.168.1.9", MAC_B, 36000.0, 2),
    ]
    assert _run(obs) == []


def test_multiple_conflicting_macs_for_one_ip():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_C, 10.0, 2),
        _obs("192.168.1.1", MAC_A, 15.0, 3),
    ]
    detections = _run(obs)
    assert len(detections) == 1
    assert detections[0].observed_metrics["distinct_mac_count"] == 3


def test_unrelated_ips_are_independent():
    obs = [_obs("192.168.1.1", MAC_A, t, i) for i, t in enumerate([0.0, 10.0, 20.0])]
    obs += [_obs("192.168.1.2", MAC_B, t, i + 100) for i, t in enumerate([0.0, 10.0, 20.0])]
    assert _run(obs) == []  # neither IP has a conflicting mapping


def test_multiple_hosts_with_independent_conflicts():
    conflict_a = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    conflict_b = [
        _obs("192.168.1.2", MAC_C, 0.0, 100),
        _obs("192.168.1.2", "dd:dd:dd:dd:dd:dd", 5.0, 101),
        _obs("192.168.1.2", MAC_C, 10.0, 102),
        _obs("192.168.1.2", "dd:dd:dd:dd:dd:dd", 15.0, 103),
    ]
    detections = _run(conflict_a + conflict_b)
    assert len(detections) == 2
    ips = {d.observed_metrics["ip"] for d in detections}
    assert ips == {"192.168.1.1", "192.168.1.2"}


def test_gratuitous_arp_observation_is_recorded_but_not_required():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1, is_gratuitous=True, target_ip="192.168.1.1"),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    detections = _run(obs)
    assert len(detections) == 1
    assert detections[0].observed_metrics["gratuitous_observation_count"] == 1


def test_repeated_conflict_threshold_override_changes_behavior():
    # 3 observations, 2 distinct MACs, gap of 5s (rapid) but count
    # below default repeated-conflict threshold of 4 - rapid_change
    # alone already satisfies the default required_signal_count of 1,
    # so this triggers regardless; verify the repeated_conflict signal
    # specifically appears only once the threshold is lowered.
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
    ]
    baseline = _run(obs)
    assert len(baseline) == 1
    assert "repeated_conflict" not in baseline[0].observed_metrics["triggered_signals"]
    loosened = _run(obs, config_params={REPEATED_CONFLICT_THRESHOLD_KEY: 3})
    assert "repeated_conflict" in loosened[0].observed_metrics["triggered_signals"]


def test_rapid_change_window_override_changes_behavior():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_A, 50.0, 1),
        _obs("192.168.1.1", MAC_B, 500.0, 2),
        _obs("192.168.1.1", MAC_A, 1000.0, 3),
    ]
    # min flip gap is 450s (50->500) -> default rapid window (300s) is
    # not met, but total observations (4) meets the default
    # repeated-conflict threshold (4), so this still triggers via that
    # signal alone.
    baseline = _run(obs)
    assert len(baseline) == 1
    assert "rapid_change" not in baseline[0].observed_metrics["triggered_signals"]
    assert "repeated_conflict" in baseline[0].observed_metrics["triggered_signals"]
    loosened = _run(obs, config_params={RAPID_CHANGE_WINDOW_SECONDS_KEY: 1000.0})
    assert "rapid_change" in loosened[0].observed_metrics["triggered_signals"]


def test_required_signal_count_override_requires_both_signals():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
    ]  # rapid_change true, repeated_conflict false (3 < 4)
    assert len(_run(obs)) == 1
    stricter = _run(obs, config_params={REQUIRED_SIGNAL_COUNT_KEY: 2})
    assert stricter == []


def test_minimum_mapping_observations_override_changes_behavior():
    obs = [_obs("192.168.1.5", MAC_A, 0.0, 0), _obs("192.168.1.5", MAC_B, 5.0, 1)]
    assert _run(obs) == []
    detections = _run(obs, config_params={MINIMUM_MAPPING_OBSERVATIONS_KEY: 2})
    assert len(detections) == 1


def test_evidence_packet_indices_preserved():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    detections = _run(obs)
    assert set(detections[0].evidence_packet_indices) == {0, 1, 2, 3}


def test_affected_flow_keys_is_empty_arp_has_no_flow_representation():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    assert _run(obs)[0].affected_flow_keys == []


def test_explanation_does_not_overclaim():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    explanation = _run(obs)[0].explanation
    assert "192.168.1.1" in explanation
    assert "not confirmed spoofing" in explanation.lower()
    assert "dhcp" in explanation.lower()
    assert "cannot confirm attacker identity" in explanation.lower()
    assert "confirmed man-in-the-middle" not in explanation.lower()


def test_no_fabricated_confidence():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    assert _run(obs)[0].confidence is None


def test_no_fabricated_severity():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    assert not hasattr(_run(obs)[0], "severity")


def test_deterministic_output():
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    result_a = _run(obs)
    result_b = _run(obs)
    assert [d.model_dump() for d in result_a] == [d.model_dump() for d in result_b]


def test_registers_with_detector_registry():
    registry = DetectorRegistry()
    registry.register(ArpSpoofingDetector())
    assert "arp_spoofing" in registry
    assert registry.get("arp_spoofing").metadata.category == "network_layer_conflict"


def test_detection_engine_integration():
    registry = DetectorRegistry()
    registry.register(ArpSpoofingDetector())
    engine = DetectionEngine(registry)
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    result = engine.run(FeatureSet(arp_observations=obs))
    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "arp_spoofing"
    assert result.errors == []


def test_detector_can_be_disabled_via_engine():
    registry = DetectorRegistry()
    registry.register(ArpSpoofingDetector())
    engine = DetectionEngine(registry, configs={"arp_spoofing": DetectorConfig(enabled=False)})
    obs = [
        _obs("192.168.1.1", MAC_A, 0.0, 0),
        _obs("192.168.1.1", MAC_B, 5.0, 1),
        _obs("192.168.1.1", MAC_A, 10.0, 2),
        _obs("192.168.1.1", MAC_B, 15.0, 3),
    ]
    result = engine.run(FeatureSet(arp_observations=obs))
    assert result.detections == []


def test_observations_missing_sender_mac_are_skipped_safely():
    obs = [
        ArpObservation(timestamp=0.0, packet_index=0, sender_ip="192.168.1.1", sender_mac=None),
        _obs("192.168.1.1", MAC_A, 5.0, 1),
        _obs("192.168.1.1", MAC_B, 10.0, 2),
    ]
    # Should not raise; the None-mac observation is simply excluded from grouping.
    _run(obs)
