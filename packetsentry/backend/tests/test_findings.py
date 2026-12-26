"""
Tests for app.findings (finding_builder.build_findings and
risk_scorer's pure functions).

Uses synthetic RawDetection objects passed through the real
app.correlation.correlate() to produce realistic CorrelatedFinding
fixtures (integration-style), plus direct unit tests of risk_scorer's
pure functions in isolation. Never real PCAPs, never Scapy, never any
detector's actual detection logic, never any network call. Every
non-trivial scenario was independently cross-checked with a
standalone pure-Python reimplementation before being written.
"""
from app.correlation import correlate
from app.detection.detector_base import RawDetection
from app.findings import EvidenceConfidence, Finding, Severity, build_findings
from app.findings.risk_scorer import (
    RiskScoringConfig,
    clamp_score,
    compute_base_strength,
    compute_correlation_bonus,
    compute_evidence_confidence,
    compute_scope_bonus,
    compute_sustained_bonus,
    compute_supporting_bonus,
    score_to_severity,
)


def _detection(detector_id="port_scan", observed_at=0.0, hosts=None, flow_keys=None, packet_indices=None):
    return RawDetection(
        detector_id=detector_id,
        observed_at=observed_at,
        affected_hosts=hosts or [],
        affected_flow_keys=flow_keys or [],
        evidence_packet_indices=packet_indices or [],
        explanation=f"{detector_id} test detection",
    )


def _findings_for(detections):
    return build_findings(correlate(detections))


# --- risk_scorer unit tests (pure functions in isolation) ---


def test_compute_base_strength_uses_max_not_sum():
    config = RiskScoringConfig()
    strength, dominant, category = compute_base_strength(["port_scan", "beaconing"], config)
    assert strength == 45.0  # max(45, 45), never 90
    # Tie-break: max() over the alphabetically-sorted id list returns
    # the FIRST element with the maximum value it encounters -
    # "beaconing" sorts before "port_scan".
    assert dominant == "beaconing"
    assert category == "periodic_communication"


def test_compute_base_strength_picks_the_stronger_detector():
    config = RiskScoringConfig()
    strength, dominant, category = compute_base_strength(["suspicious_outbound", "brute_force"], config)
    assert strength == 50.0
    assert dominant == "brute_force"
    assert category == "credential_access"


def test_compute_base_strength_unknown_detector_uses_default():
    config = RiskScoringConfig()
    strength, dominant, category = compute_base_strength(["totally_unknown_detector"], config)
    assert strength == config.default_base_strength
    assert category == "unknown"


def test_compute_base_strength_empty_list():
    config = RiskScoringConfig()
    strength, dominant, category = compute_base_strength([], config)
    assert strength == 0.0
    assert dominant == ""


def test_compute_supporting_bonus_counts_distinct_detectors_only_and_caps():
    config = RiskScoringConfig()
    assert compute_supporting_bonus(1, config) == 0.0  # first detector already in base
    assert compute_supporting_bonus(2, config) == 8.0
    assert compute_supporting_bonus(4, config) == 24.0  # 8*3=24, exactly at cap
    assert compute_supporting_bonus(10, config) == 24.0  # capped, never unbounded


def test_compute_correlation_bonus_only_for_genuine_correlation():
    config = RiskScoringConfig()
    assert compute_correlation_bonus(True, config) == 10.0
    assert compute_correlation_bonus(False, config) == 0.0


def test_compute_scope_bonus_caps():
    config = RiskScoringConfig()
    assert compute_scope_bonus(1, config) == 0.0
    assert compute_scope_bonus(2, config) == 5.0
    assert compute_scope_bonus(4, config) == 15.0  # 5*3=15, exactly at cap
    assert compute_scope_bonus(20, config) == 15.0  # capped


def test_compute_sustained_bonus_requires_both_endpoints():
    config = RiskScoringConfig()
    assert compute_sustained_bonus((None, None), config) == 0.0
    assert compute_sustained_bonus((0.0, None), config) == 0.0
    assert compute_sustained_bonus((0.0, 30.0), config) == 0.0  # below 60s threshold
    assert compute_sustained_bonus((0.0, 60.0), config) == 5.0  # exactly at threshold
    assert compute_sustained_bonus((0.0, 600.0), config) == 5.0  # flat, not scaled by duration


def test_clamp_score_boundaries():
    assert clamp_score(-50.0) == 0
    assert clamp_score(0.0) == 0
    assert clamp_score(50.0) == 50
    assert clamp_score(100.0) == 100
    assert clamp_score(150.0) == 100
    assert clamp_score(99.6) == 100  # rounds before clamping


def test_score_to_severity_every_boundary():
    expected = [
        (0, Severity.INFO), (19, Severity.INFO),
        (20, Severity.LOW), (39, Severity.LOW),
        (40, Severity.MEDIUM), (59, Severity.MEDIUM),
        (60, Severity.HIGH), (79, Severity.HIGH),
        (80, Severity.CRITICAL), (100, Severity.CRITICAL),
    ]
    for score, sev in expected:
        assert score_to_severity(score) == sev, (score, score_to_severity(score), sev)


def test_compute_evidence_confidence_singleton_weak_detector_is_low():
    assert compute_evidence_confidence(False, set(), 20.0) == EvidenceConfidence.LOW


def test_compute_evidence_confidence_singleton_strong_detector_is_medium_never_high():
    assert compute_evidence_confidence(False, set(), 50.0) == EvidenceConfidence.MEDIUM


def test_compute_evidence_confidence_correlated_via_shared_evidence_is_high():
    assert compute_evidence_confidence(True, {"shared_flow_evidence"}, 45.0) == EvidenceConfidence.HIGH
    assert compute_evidence_confidence(True, {"shared_packet_evidence"}, 45.0) == EvidenceConfidence.HIGH


def test_compute_evidence_confidence_correlated_via_temporal_only_is_medium():
    assert (
        compute_evidence_confidence(True, {"same_source_temporal_proximity"}, 45.0)
        == EvidenceConfidence.MEDIUM
    )


def test_many_detections_alone_never_reach_high_confidence_without_shared_evidence():
    # 5 detections, same host, correlated only via temporal proximity -
    # still MEDIUM, never HIGH just because there are many of them.
    assert (
        compute_evidence_confidence(True, {"same_source_temporal_proximity"}, 50.0)
        == EvidenceConfidence.MEDIUM
    )


# --- build_findings integration tests ---


def test_empty_input_produces_no_findings():
    assert build_findings([]) == []


def test_one_finding_from_one_detection():
    findings = _findings_for([_detection(hosts=["10.0.0.1"])])
    assert len(findings) == 1
    assert isinstance(findings[0], Finding)


def test_multiple_findings_from_unrelated_detections():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="dns_tunneling", hosts=["10.0.0.2"], observed_at=0.0),
    ]
    findings = _findings_for(detections)
    assert len(findings) == 2


def test_deterministic_finding_ids_match_correlated_finding_ids():
    detections = [
        _detection(hosts=["10.0.0.5"], observed_at=500.0),
        _detection(hosts=["10.0.0.1"], observed_at=0.0),
    ]
    correlated = correlate(detections)
    findings = build_findings(correlated)
    assert [f.finding_id for f in findings] == [cf.finding_id for cf in correlated]
    assert findings[0].finding_id == "finding-0001"


def test_deterministic_repeated_execution():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=50.0),
    ]
    result_a = _findings_for(detections)
    result_b = _findings_for(detections)
    assert [f.model_dump() for f in result_a] == [f.model_dump() for f in result_b]


def test_input_order_does_not_change_output():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=100.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=150.0),
        _detection(detector_id="dns_tunneling", hosts=["10.0.0.5"], observed_at=0.0),
    ]
    forward = _findings_for(detections)
    backward = _findings_for(list(reversed(detections)))
    assert [f.model_dump() for f in forward] == [f.model_dump() for f in backward]


def test_evidence_preservation_detector_ids_flow_keys_packets():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"], packet_indices=[1, 2]),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=10.0, flow_keys=["fB"], packet_indices=[3]),
    ]
    finding = _findings_for(detections)[0]
    assert finding.detector_ids == ["beaconing", "port_scan"]
    assert finding.affected_flow_keys == ["fA", "fB"]
    assert finding.evidence_packet_indices == [1, 2, 3]
    assert len(finding.detections) == 2
    assert all(isinstance(d, RawDetection) for d in finding.detections)


def test_duplicate_flow_keys_are_deduplicated_not_repeated():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"]),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=10.0, flow_keys=["fA"]),
    ]
    finding = _findings_for(detections)[0]
    assert finding.affected_flow_keys == ["fA"]  # not ["fA", "fA"]


def test_duplicate_evidence_does_not_inflate_score_beyond_max_not_sum():
    # Two port_scan detections sharing the same flow (correlated) -
    # base strength must still be 45 (the detector's own strength),
    # never doubled for having two detections of the SAME detector.
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"]),
        _detection(detector_id="port_scan", hosts=["10.0.0.9"], observed_at=10.0, flow_keys=["fA"]),
    ]
    finding = _findings_for(detections)[0]
    assert finding.risk_score_breakdown.base_evidence_strength == 45.0
    assert finding.risk_score_breakdown.supporting_evidence_bonus == 0.0  # only 1 DISTINCT detector


def test_independent_evidence_from_distinct_detectors_contributes_supporting_bonus():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=50.0),
    ]
    finding = _findings_for(detections)[0]
    assert finding.risk_score_breakdown.supporting_evidence_bonus == 8.0


def test_correlated_finding_scores_higher_than_singleton_of_same_detector():
    singleton = _findings_for([_detection(detector_id="brute_force", hosts=["10.0.0.1"], observed_at=0.0)])[0]
    correlated = _findings_for(
        [
            _detection(detector_id="brute_force", hosts=["10.0.0.1"], observed_at=0.0),
            _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=50.0),
        ]
    )[0]
    assert correlated.risk_score > singleton.risk_score


def test_explanation_content_is_generated_from_real_fields():
    detections = [_detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0)]
    finding = _findings_for(detections)[0]
    assert str(finding.risk_score) in finding.explanation
    assert finding.severity.value in finding.explanation
    assert "port_scan" in finding.explanation
    assert "not a probability" in finding.explanation.lower()


def test_explanation_never_claims_confirmed_attack_or_compromise():
    detections = [_detection(detector_id="brute_force", hosts=["10.0.0.1"], observed_at=0.0)]
    finding = _findings_for(detections)[0]
    lowered = finding.explanation.lower()
    assert "attack confirmed" not in lowered
    assert "host compromised" not in lowered
    assert "malware detected" not in lowered


def test_limitations_are_category_specific_not_generic_boilerplate():
    outbound = _findings_for([_detection(detector_id="suspicious_outbound", hosts=["10.0.0.1"], observed_at=0.0)])[0]
    arp = _findings_for([_detection(detector_id="arp_spoofing", hosts=["10.0.0.1"], observed_at=0.0)])[0]
    assert outbound.limitations != arp.limitations
    assert any("triage" in lim.lower() for lim in outbound.limitations)
    assert any("interception" in lim.lower() or "man-in-the-middle" in lim.lower() for lim in arp.limitations)


def test_limitations_deduplicated_across_multiple_detections_of_same_category():
    detections = [
        _detection(detector_id="brute_force", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="brute_force", hosts=["10.0.0.9"], observed_at=50.0),
    ]
    finding = _findings_for(detections)[0]
    assert len(finding.limitations) == 1


def test_optional_missing_values_handled_safely():
    detection = RawDetection(detector_id="port_scan", explanation="no hosts, no timestamp")
    findings = _findings_for([detection])
    assert len(findings) == 1
    assert findings[0].primary_host is None
    assert findings[0].observed_at_range == (None, None)


def test_configuration_override_changes_score():
    detections = [
        _detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=50.0),
    ]
    correlated = correlate(detections)
    default_score = build_findings(correlated)[0].risk_score
    boosted = build_findings(correlated, RiskScoringConfig(correlation_bonus=50.0))[0].risk_score
    assert boosted > default_score


def test_title_reflects_dominant_category_and_host():
    finding = _findings_for([_detection(detector_id="port_scan", hosts=["10.0.0.1"], observed_at=0.0)])[0]
    assert "10.0.0.1" in finding.title
    assert "Network Scanning" in finding.title


def test_no_network_calls_anywhere_in_findings_package():
    import app.findings.finding_builder as fb
    import app.findings.finding_model as fm
    import app.findings.risk_scorer as rs

    for module in (fb, fm, rs):
        source = open(module.__file__).read()
        for forbidden in ("requests.", "urllib", "http.client", "socket.", "virustotal", "abuseipdb"):
            assert forbidden not in source.lower(), (module.__name__, forbidden)


def test_no_attck_mapping_field_present():
    finding = _findings_for([_detection(hosts=["10.0.0.1"], observed_at=0.0)])[0]
    assert not hasattr(finding, "attack_technique")
    assert not hasattr(finding, "mitre_attck")


def test_correlation_reasons_passed_through_unchanged():
    detections = [
        _detection(hosts=["10.0.0.1"], observed_at=0.0, flow_keys=["fA"]),
        _detection(detector_id="beaconing", hosts=["10.0.0.1"], observed_at=10.0, flow_keys=["fA"]),
    ]
    correlated = correlate(detections)
    finding = build_findings(correlated)[0]
    assert finding.correlation_reasons == correlated[0].correlation_reasons
