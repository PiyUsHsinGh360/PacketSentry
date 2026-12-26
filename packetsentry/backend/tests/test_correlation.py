"""
Tests for app.correlation.correlator.correlate.

Uses synthetic RawDetection objects - never real PCAPs, never Scapy,
never live traffic, never any detector's actual detection logic (this
tests correlation in isolation from the detectors that produce its
input). Every scenario was independently cross-checked with a
standalone pure-Python reimplementation before being written.
"""
from app.correlation import CorrelatedFinding, CorrelationConfig, correlate
from app.detection.detector_base import RawDetection


def _detection(
    detector_id="port_scan",
    observed_at=0.0,
    hosts=None,
    flow_keys=None,
    packet_indices=None,
    explanation="test detection",
):
    return RawDetection(
        detector_id=detector_id,
        observed_at=observed_at,
        affected_hosts=hosts or [],
        affected_flow_keys=flow_keys or [],
        evidence_packet_indices=packet_indices or [],
        explanation=explanation,
    )


# --- input handling ---


def test_empty_detection_list_returns_empty():
    assert correlate([]) == []


def test_single_detection_produces_one_singleton_finding():
    findings = correlate([_detection(hosts=["10.0.0.1"])])
    assert len(findings) == 1
    assert len(findings[0].detections) == 1
    assert findings[0].is_correlated is False


def test_multiple_unrelated_detections_produce_separate_findings():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.2"], observed_at=0.0),
        _detection(hosts=["10.0.0.3"], observed_at=0.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 3
    assert all(not f.is_correlated for f in findings)


# --- correlation rules ---


def test_same_source_within_temporal_window_correlates():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=100.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=150.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 1
    assert findings[0].is_correlated is True
    assert findings[0].primary_host == "10.0.0.1"
    assert {r.rule for r in findings[0].correlation_reasons} == {"same_source_temporal_proximity"}


def test_same_source_outside_temporal_window_does_not_correlate():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=10_000.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 2
    assert all(not f.is_correlated for f in findings)


def test_different_source_does_not_correlate_even_at_same_time():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=100.0),
        _detection(hosts=["10.0.0.2"], observed_at=100.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 2


def test_shared_flow_key_correlates_regardless_of_host_or_time():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["flow-A"]),
        _detection(hosts=["10.0.0.9"], observed_at=99_999.0, flow_keys=["flow-A", "flow-B"]),
    ]
    findings = correlate(detections)
    assert len(findings) == 1
    assert findings[0].is_correlated is True
    reasons = findings[0].correlation_reasons
    assert len(reasons) == 1
    assert reasons[0].rule == "shared_flow_evidence"
    assert "flow-A" in reasons[0].detail


def test_shared_packet_evidence_correlates():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, packet_indices=[10, 11, 12]),
        _detection(hosts=["10.0.0.9"], observed_at=99_999.0, packet_indices=[12, 13]),
    ]
    findings = correlate(detections)
    assert len(findings) == 1
    assert findings[0].correlation_reasons[0].rule == "shared_packet_evidence"


def test_temporal_proximity_boundary_exact_window():
    config = CorrelationConfig(temporal_correlation_window_seconds=300.0)
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=300.0),
    ]
    findings = correlate(detections, config)
    assert len(findings) == 1  # exactly at the boundary is inclusive


def test_temporal_proximity_boundary_one_second_over():
    config = CorrelationConfig(temporal_correlation_window_seconds=300.0)
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=300.1),
    ]
    findings = correlate(detections, config)
    assert len(findings) == 2


def test_missing_observed_at_prevents_temporal_correlation():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=None),
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 2  # cannot establish temporal proximity without both timestamps


def test_multiple_detections_merge_into_one_finding():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="dns_tunneling", hosts=["10.0.0.1"], observed_at=50.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=100.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 1
    assert len(findings[0].detections) == 3
    assert findings[0].detector_ids == ["beaconing", "dns_tunneling", "port_scan"]


def test_multiple_independent_findings_from_different_host_clusters():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=50.0),
        _detection(hosts=["10.0.0.5"], observed_at=0.0),
        _detection(hosts=["10.0.0.5"], observed_at=50.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 2
    assert all(f.is_correlated for f in findings)
    hosts = {f.primary_host for f in findings}
    assert hosts == {"10.0.0.1", "10.0.0.5"}


def test_no_accidental_cross_host_merging_in_a_mixed_capture():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"]),
        _detection(hosts=["10.0.0.1"], observed_at=50.0, flow_keys=["fA"]),
        _detection(hosts=["10.0.0.9"], observed_at=0.0),  # unrelated host, same time, no shared evidence
    ]
    findings = correlate(detections)
    assert len(findings) == 2
    correlated = [f for f in findings if f.is_correlated]
    assert len(correlated) == 1
    assert len(correlated[0].detections) == 2


def test_transitive_correlation_chains_through_an_intermediate_detection():
    # A-B share a flow key; B-C share host+time; A and C alone share
    # neither - all three must still land in one finding (transitive).
    detections = [
        _detection(detector_id="a", hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"]),
        _detection(detector_id="b", hosts=["10.0.0.9"], observed_at=9_999.0, flow_keys=["fA"]),
        _detection(detector_id="c", hosts=["10.0.0.9"], observed_at=10_000.0),
    ]
    findings = correlate(detections)
    assert len(findings) == 1
    assert len(findings[0].detections) == 3


# --- evidence preservation ---


def test_detector_ids_preserved_in_finding():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=10.0),
    ]
    findings = correlate(detections)
    assert findings[0].detector_ids == ["beaconing", "port_scan"]


def test_affected_flow_keys_preserved_on_each_member_detection():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA", "fB"]),
        _detection(hosts=["10.0.0.1"], observed_at=10.0, flow_keys=["fA"]),
    ]
    findings = correlate(detections)
    flow_sets = [set(d.affected_flow_keys) for d in findings[0].detections]
    assert {"fA", "fB"} in flow_sets
    assert {"fA"} in flow_sets


def test_packet_evidence_preserved_on_each_member_detection():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, packet_indices=[1, 2]),
        _detection(hosts=["10.0.0.1"], observed_at=10.0, packet_indices=[2, 3]),
    ]
    findings = correlate(detections)
    packet_sets = [set(d.evidence_packet_indices) for d in findings[0].detections]
    assert {1, 2} in packet_sets
    assert {2, 3} in packet_sets


def test_original_explanations_preserved_verbatim():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, explanation="original explanation one"),
        _detection(hosts=["10.0.0.1"], observed_at=10.0, explanation="original explanation two"),
    ]
    findings = correlate(detections)
    explanations = {d.explanation for d in findings[0].detections}
    assert explanations == {"original explanation one", "original explanation two"}


def test_singleton_finding_explanation_states_it_is_uncorrelated():
    findings = correlate([_detection(hosts=["10.0.0.1"], observed_at=0.0)])
    assert "uncorrelated" in findings[0].explanation.lower()


def test_correlated_finding_explanation_does_not_overclaim():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=10.0),
    ]
    explanation = correlate(detections)[0].explanation.lower()
    assert "does not confirm" in explanation
    assert "attacker identity" in explanation
    assert "compromise" in explanation
    assert "confirmed" not in explanation.replace("does not confirm", "")


# --- determinism ---


def test_same_input_produces_identical_output():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=50.0),
        _detection(detector_id="dns_tunneling", hosts=["10.0.0.5"], observed_at=0.0),
    ]
    result_a = correlate(detections)
    result_b = correlate(detections)
    assert [f.model_dump() for f in result_a] == [f.model_dump() for f in result_b]


def test_input_ordering_does_not_change_output():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=100.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=150.0),
        _detection(detector_id="dns_tunneling", hosts=["10.0.0.5"], observed_at=0.0),
    ]
    forward = correlate(detections)
    backward = correlate(list(reversed(detections)))
    assert [f.model_dump() for f in forward] == [f.model_dump() for f in backward]


def test_finding_ids_are_sequential_and_deterministic():
    detections = [
        _detection(hosts=["10.0.0.5"], observed_at=500.0),
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
    ]
    findings = correlate(detections)
    assert [f.finding_id for f in findings] == ["finding-0001", "finding-0002"]
    # Earlier-observed finding sorts first regardless of input order.
    assert findings[0].primary_host == "10.0.0.1"


# --- deduplication ---


def test_repeated_identical_detections_do_not_create_duplicate_findings():
    detection = _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"])
    detection_copy = _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"])
    findings = correlate([detection, detection_copy])
    assert len(findings) == 1
    assert len(findings[0].detections) == 2


def test_overlapping_relationships_do_not_duplicate_correlation_reasons():
    # Three detections all sharing the same flow key - every pair
    # matches the same rule, but reasons must be deduplicated, not
    # repeated once per pair.
    detections = [
        _detection(detector_id="a", hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"]),
        _detection(detector_id="b", hosts=["10.0.0.1"], observed_at=10.0, flow_keys=["fA"]),
        _detection(detector_id="c", hosts=["10.0.0.1"], observed_at=20.0, flow_keys=["fA"]),
    ]
    findings = correlate(detections)
    assert len(findings) == 1
    assert len(findings[0].correlation_reasons) == 1


# --- configuration ---


def test_default_temporal_window_is_300_seconds():
    assert CorrelationConfig().temporal_correlation_window_seconds == 300.0


def test_temporal_window_override_widens_correlation():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=1000.0),
    ]
    assert len(correlate(detections)) == 2  # default window (300s) too narrow
    widened = correlate(detections, CorrelationConfig(temporal_correlation_window_seconds=2000.0))
    assert len(widened) == 1


def test_temporal_window_override_narrows_correlation():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=100.0),
    ]
    assert len(correlate(detections)) == 1  # default window (300s) covers this
    narrowed = correlate(detections, CorrelationConfig(temporal_correlation_window_seconds=10.0))
    assert len(narrowed) == 2


# --- safety / honesty ---


def test_correlated_finding_has_no_confidence_field():
    findings = correlate([_detection(hosts=["10.0.0.1"], observed_at=0.0)])
    assert not hasattr(findings[0], "confidence")


def test_correlated_finding_has_no_severity_field():
    findings = correlate([_detection(hosts=["10.0.0.1"], observed_at=0.0)])
    assert not hasattr(findings[0], "severity")


def test_correlated_finding_has_no_attck_field():
    findings = correlate([_detection(hosts=["10.0.0.1"], observed_at=0.0)])
    assert not hasattr(findings[0], "attack_technique")
    assert not hasattr(findings[0], "mitre_attck")


def test_underlying_raw_detections_are_never_discarded():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, explanation="detection one"),
        _detection(hosts=["10.0.0.1"], observed_at=10.0, explanation="detection two"),
    ]
    findings = correlate(detections)
    assert isinstance(findings[0].detections[0], RawDetection)
    assert isinstance(findings[0].detections[1], RawDetection)


def test_model_dump_summary_is_json_safe_and_excludes_full_detections():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
        _detection(hosts=["10.0.0.1"], observed_at=10.0),
    ]
    summary = correlate(detections)[0].model_dump_summary()
    assert "detections" not in summary
    assert summary["detection_count"] == 2
    assert summary["is_correlated"] is True


def test_empty_hosts_and_missing_data_handled_safely():
    detections = [
        RawDetection(detector_id="x", explanation="no hosts, no timestamp"),
        RawDetection(detector_id="y", explanation="also nothing"),
    ]
    findings = correlate(detections)  # must not raise
    assert len(findings) == 2
    assert all(not f.is_correlated for f in findings)
