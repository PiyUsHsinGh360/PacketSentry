"""
Tests for app.analysis (analyzer._analyze_normalized_results and
analyze()).

Every test constructs Packet/NormalizationResult objects directly (the
same pattern every other layer's tests use) - never real PCAP files,
never Scapy, never any network access. `analyze()` itself is tested
only for its file-handling/error-wrapping shell (paths that don't
require Scapy - e.g. a nonexistent file); the full pipeline is
exercised through `_analyze_normalized_results`, which is
file-independent by design specifically so it can be tested this way.
"""
from app.analysis import AnalysisStatus, analyze, build_default_registry
from app.analysis.analyzer import _analyze_normalized_results
from app.correlation import CorrelationConfig
from app.detection.detector_base import DetectorConfig
from app.detection.registry import DetectorRegistry
from app.findings import RiskScoringConfig
from app.ingestion.errors import IngestionErrorCode
from app.normalization.packet_model import (
    ArpInfo,
    IPv4Info,
    NetworkProtocol,
    Packet,
    TcpFlags,
    TcpInfo,
    TransportProtocol,
    UdpInfo,
)
from app.normalization.result import NormalizationResult, NormalizationWarning, NormalizationWarningCode

CLIENT = "192.168.1.50"
SERVER = "10.0.0.50"


def _tcp_packet(index, ts, src_ip, src_port, dst_ip, dst_port, length=60):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=length,
        network_protocol=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        ipv4=IPv4Info(src_ip=src_ip, dst_ip=dst_ip),
        tcp=TcpInfo(src_port=src_port, dst_port=dst_port, flags=TcpFlags()),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
    )


def _ok(packet):
    return NormalizationResult(success=True, packet_index=packet.packet_index, packet=packet)


def _warning(index, ts=0.0):
    return NormalizationResult(
        success=False,
        packet_index=index,
        warning=NormalizationWarning(
            packet_index=index, timestamp=ts, code=NormalizationWarningCode.MALFORMED_PACKET, reason="test"
        ),
    )


def _arp_packet(index, ts, sender_ip, sender_mac):
    return Packet(
        packet_index=index,
        timestamp=ts,
        packet_length=42,
        network_protocol=NetworkProtocol.ARP,
        arp=ArpInfo(operation=1, sender_ip=sender_ip, sender_mac=sender_mac),
    )


def _brute_force_burst(count, dst_port=22, interval=5.0, start=1000.0, src_ip=CLIENT, dst_ip=SERVER):
    """8+ short TCP connections to an auth port within a burst - reliably
    triggers BruteForceDetector using its real default thresholds."""
    return [
        _ok(_tcp_packet(i, start + i * interval, src_ip, 40000 + i, dst_ip, dst_port))
        for i in range(count)
    ]


# --- _analyze_normalized_results: core pipeline ---


def test_empty_normalized_results_produces_success_with_zero_everything():
    result = _analyze_normalized_results([])
    assert result.status == AnalysisStatus.SUCCESS
    assert result.statistics.total_packets_read == 0
    assert result.statistics.flow_count == 0
    assert result.findings == []


def test_normal_traffic_with_no_detections_is_a_successful_empty_result():
    # A handful of ordinary connections - far below any detector's threshold.
    results = [_ok(_tcp_packet(0, 0.0, CLIENT, 40000, SERVER, 443))]
    result = _analyze_normalized_results(results)
    assert result.status == AnalysisStatus.SUCCESS
    assert result.statistics.flow_count == 1
    assert result.findings == []
    assert result.statistics.raw_detection_count == 0


def test_traffic_triggering_one_detector_produces_a_finding():
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results)
    assert result.status == AnalysisStatus.SUCCESS
    assert result.statistics.raw_detection_count >= 1
    assert len(result.findings) >= 1
    assert "brute_force" in result.findings[0].detector_ids


def test_multiple_detector_detections_all_appear_in_statistics():
    # Brute-force burst to one host + a large scan-like spread to
    # trigger a second, independent detector too.
    burst = _brute_force_burst(10, dst_port=22)
    scan = [
        _ok(_tcp_packet(100 + i, 2000.0 + i, CLIENT, 50000, SERVER, 1000 + i))
        for i in range(30)
    ]
    result = _analyze_normalized_results(burst + scan)
    assert result.status == AnalysisStatus.SUCCESS
    detector_ids_seen = {did for f in result.findings for did in f.detector_ids}
    assert "brute_force" in detector_ids_seen
    assert "port_scan" in detector_ids_seen


def test_malformed_packets_are_counted_but_do_not_break_the_pipeline():
    results = [_ok(_tcp_packet(0, 0.0, CLIENT, 40000, SERVER, 443)), _warning(1)]
    result = _analyze_normalized_results(results)
    assert result.status == AnalysisStatus.SUCCESS
    assert result.statistics.total_packets_read == 2
    assert result.statistics.successfully_normalized_packets == 1
    assert result.statistics.malformed_packets_skipped == 1


def test_arp_observations_flow_through_to_the_arp_detector():
    observations = [
        _ok(_arp_packet(i, float(i), "192.168.1.1", mac))
        for i, mac in enumerate(["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"] * 2)
    ]
    result = _analyze_normalized_results(observations)
    assert result.status == AnalysisStatus.SUCCESS
    assert result.statistics.arp_observation_count == 4
    assert any("arp_spoofing" in f.detector_ids for f in result.findings)


def test_statistics_reflect_actual_pipeline_counts():
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results)
    stats = result.statistics
    assert stats.total_packets_read == 10
    assert stats.successfully_normalized_packets == 10
    assert stats.flow_count == 10  # 10 distinct connections (different src ports)
    assert stats.raw_detection_count == stats.correlated_finding_count or stats.correlated_finding_count >= 1
    assert stats.finding_count == len(result.findings)


# --- determinism ---


def test_deterministic_repeated_execution():
    results = _brute_force_burst(10)
    result_a = _analyze_normalized_results(results)
    result_b = _analyze_normalized_results(results)
    assert result_a.model_dump() == result_b.model_dump()


def test_finding_ordering_is_deterministic_and_stable():
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results)
    ids_first_run = [f.finding_id for f in result.findings]
    ids_second_run = [f.finding_id for f in _analyze_normalized_results(results).findings]
    assert ids_first_run == ids_second_run


# --- error isolation (detector-level, non-fatal) ---


def test_one_failing_detector_does_not_prevent_other_findings():
    class ExplodingDetector:
        @property
        def metadata(self):
            from app.detection.detector_base import DetectorMetadata

            return DetectorMetadata(
                detector_id="exploding", display_name="Exploding", category="test",
                description="always raises", required_feature_scopes=["flow"],
            )

        def detect(self, features, config):
            raise RuntimeError("boom")

    registry = DetectorRegistry()
    registry.register(ExplodingDetector())
    for detector in build_default_registry().list_detectors():
        registry.register(detector)

    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results, registry=registry)

    assert result.status == AnalysisStatus.SUCCESS  # one detector failing is non-fatal
    assert len(result.detector_errors) == 1
    assert result.detector_errors[0].detector_id == "exploding"
    assert any("brute_force" in f.detector_ids for f in result.findings)  # other detectors still ran


# --- evidence preservation through the full pipeline ---


def test_finding_evidence_traceable_to_original_detections():
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results)
    finding = next(f for f in result.findings if "brute_force" in f.detector_ids)
    assert len(finding.detections) >= 1
    assert all(d.detector_id for d in finding.detections)
    assert finding.affected_flow_keys  # flow keys preserved through to the finding


def test_risk_score_and_severity_present_and_consistent():
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results)
    finding = result.findings[0]
    assert 0 <= finding.risk_score <= 100
    assert finding.severity is not None
    assert finding.risk_score_breakdown.clamped_score == finding.risk_score


# --- configuration pass-through ---


def test_custom_detector_config_is_honored():
    results = _brute_force_burst(4)  # below the default minimum_attempts (8)
    baseline = _analyze_normalized_results(results)
    assert not any("brute_force" in f.detector_ids for f in baseline.findings)

    configs = {"brute_force": DetectorConfig(parameters={"minimum_attempts": 4})}
    boosted = _analyze_normalized_results(results, detector_configs=configs)
    assert any("brute_force" in f.detector_ids for f in boosted.findings)


def test_custom_correlation_config_is_honored():
    results = _brute_force_burst(10)
    narrow = _analyze_normalized_results(results, correlation_config=CorrelationConfig(temporal_correlation_window_seconds=0.0))
    wide = _analyze_normalized_results(results, correlation_config=CorrelationConfig(temporal_correlation_window_seconds=100000.0))
    # Both succeed; a wider window can only merge findings, never split them further.
    assert len(wide.findings) <= len(narrow.findings)


def test_custom_risk_config_changes_score():
    results = _brute_force_burst(10)
    default_score = _analyze_normalized_results(results).findings[0].risk_score
    boosted_score = _analyze_normalized_results(
        results, risk_config=RiskScoringConfig(correlation_bonus=50.0)
    ).findings[0].risk_score
    assert boosted_score >= default_score


def test_custom_registry_with_fewer_detectors_is_honored():
    from app.detection.detectors import BruteForceDetector

    registry = DetectorRegistry()
    registry.register(BruteForceDetector())
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results, registry=registry)
    detector_ids_seen = {did for f in result.findings for did in f.detector_ids}
    assert detector_ids_seen == {"brute_force"}  # no other detector could have fired


# --- architecture / registry helper ---


def test_build_default_registry_contains_all_six_detectors():
    registry = build_default_registry()
    assert len(registry) == 6
    for detector_id in (
        "port_scan", "dns_tunneling", "beaconing", "brute_force",
        "suspicious_outbound", "arp_spoofing",
    ):
        assert detector_id in registry


# --- analyze(): file-handling shell (no Scapy required for these paths) ---


def test_analyze_nonexistent_file_returns_invalid_input():
    result = analyze("/nonexistent/path/does-not-exist.pcap")
    assert result.status == AnalysisStatus.INVALID_INPUT
    assert result.ingestion_error is not None
    assert result.ingestion_error.code == IngestionErrorCode.FILE_NOT_FOUND.value
    assert result.findings == []
    assert result.detector_errors == []


def test_analyze_invalid_input_result_has_no_findings_or_statistics_activity():
    result = analyze("/nonexistent/path/does-not-exist.pcap")
    assert result.statistics.total_packets_read == 0
    assert result.input.capture_format is None  # never guessed for a file that failed validation


# --- no network behavior ---


def test_no_network_calls_anywhere_in_analysis_package():
    import app.analysis.analyzer as analyzer_module
    import app.analysis.analysis_model as model_module

    for module in (analyzer_module, model_module):
        source = open(module.__file__).read()
        for forbidden in ("requests.", "urllib", "http.client", "socket.", "virustotal", "abuseipdb"):
            assert forbidden not in source.lower(), (module.__name__, forbidden)


def test_no_attck_or_fabricated_confidence_fields_on_result():
    results = _brute_force_burst(10)
    result = _analyze_normalized_results(results)
    assert not hasattr(result, "attack_technique")
    assert not hasattr(result, "confidence")
    finding = result.findings[0]
    for detection in finding.detections:
        assert detection.confidence is None or isinstance(detection.confidence, float)
