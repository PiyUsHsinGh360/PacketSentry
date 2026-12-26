"""
Unit tests for `app/reporting/report_renderer.py`, exercising it
directly against synthetic `AnalysisResult`/`Finding` objects - the
same convention every lower layer's tests already use (no real PCAP
required for these).
"""
from datetime import datetime, timezone

from app.analysis.analysis_model import (
    AnalysisResult,
    AnalysisStatus,
    IngestionErrorSummary,
    InputMetadata,
    ProcessingStatistics,
)
from app.findings.finding_model import (
    EvidenceConfidence,
    Finding,
    RiskScoreBreakdown,
    Severity,
)
from app.reporting.report_renderer import render_html_report

_FIXED_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_finding(**overrides) -> Finding:
    defaults = dict(
        finding_id="finding-0001",
        title="Port Scan Detected",
        category="reconnaissance",
        severity=Severity.HIGH,
        risk_score=72,
        risk_score_breakdown=RiskScoreBreakdown(
            base_evidence_strength=40.0,
            supporting_evidence_bonus=10.0,
            correlation_bonus=15.0,
            scope_bonus=7.0,
            sustained_activity_bonus=0.0,
            raw_total=72.0,
            clamped_score=72,
        ),
        evidence_confidence=EvidenceConfidence.HIGH,
        detector_ids=["port_scan"],
        supporting_detection_count=3,
        primary_host="10.0.0.5",
        affected_hosts=["10.0.0.5", "10.0.0.9"],
        affected_flow_keys=["10.0.0.5:1234-10.0.0.9:80-TCP"],
        evidence_packet_indices=[1, 2, 3],
        observed_at_range=(1000.0, 1005.0),
        explanation="Host 10.0.0.5 contacted 30 distinct ports on 10.0.0.9 within 5 seconds.",
        limitations=["Packet capture does not include response payloads."],
        correlation_reasons=[],
        detections=[],
    )
    defaults.update(overrides)
    return Finding(**defaults)


def _make_success_result(findings=None, detector_errors=None) -> AnalysisResult:
    return AnalysisResult(
        status=AnalysisStatus.SUCCESS,
        input=InputMetadata(path="irrelevant", capture_format="PCAP"),
        statistics=ProcessingStatistics(
            total_packets_read=100,
            successfully_normalized_packets=100,
            flow_count=10,
            host_count=2,
            raw_detection_count=3,
            correlated_finding_count=1,
            finding_count=len(findings or []),
        ),
        findings=findings or [],
        detector_errors=detector_errors or [],
    )


# --- basic rendering ---


def test_render_success_result_with_findings():
    result = _make_success_result(findings=[_make_finding()])
    html = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    assert "<!DOCTYPE html>" in html
    assert "Port Scan Detected" in html
    assert "capture.pcap" in html
    assert "HIGH" in html
    assert "72" in html


def test_render_success_result_with_zero_findings():
    result = _make_success_result(findings=[])
    html = render_html_report(result, filename="clean.pcap", generated_at=_FIXED_TIME)
    assert "No findings were produced" in html
    assert "Findings (0)" in html


def test_render_invalid_input_result():
    result = AnalysisResult(
        status=AnalysisStatus.INVALID_INPUT,
        input=InputMetadata(path="irrelevant", capture_format=None),
        ingestion_error=IngestionErrorSummary(
            code="CORRUPTED_CAPTURE", message="internal detail that stays server-side"
        ),
    )
    html = render_html_report(result, filename="bad.pcap", generated_at=_FIXED_TIME)
    assert "could not be completed" in html.lower()
    assert "CORRUPTED_CAPTURE" in html


def test_render_includes_detector_errors_without_hiding_findings():
    from app.detection.engine import DetectorExecutionError

    result = _make_success_result(
        findings=[_make_finding()],
        detector_errors=[
            DetectorExecutionError(
                detector_id="beaconing", error_type="ValueError", message="synthetic failure"
            )
        ],
    )
    html = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    assert "Port Scan Detected" in html
    assert "beaconing" in html
    assert "non-fatal" in html.lower()


# --- determinism ---


def test_rendering_is_deterministic_for_same_inputs():
    result = _make_success_result(findings=[_make_finding()])
    first = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    second = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    assert first == second


def test_generated_at_defaults_to_now_when_omitted():
    result = _make_success_result(findings=[])
    html = render_html_report(result, filename="capture.pcap")
    assert str(datetime.now(timezone.utc).year) in html


# --- security: HTML/script content from packet-derived fields must be escaped ---


def test_untrusted_host_field_is_html_escaped():
    malicious_host = "<script>alert(1)</script>"
    finding = _make_finding(affected_hosts=[malicious_host], primary_host=malicious_host)
    result = _make_success_result(findings=[finding])
    html = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_untrusted_explanation_field_is_html_escaped():
    finding = _make_finding(explanation='<img src=x onerror="alert(1)">')
    result = _make_success_result(findings=[finding])
    html = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    assert "<img src=x onerror=" not in html


def test_untrusted_filename_is_html_escaped():
    result = _make_success_result(findings=[])
    html = render_html_report(
        result, filename="<script>evil()</script>.pcap", generated_at=_FIXED_TIME
    )
    assert "<script>evil()</script>" not in html


def test_untrusted_correlation_reason_detail_is_html_escaped():
    from app.correlation.correlation_model import CorrelationReason

    finding = _make_finding(
        correlation_reasons=[
            CorrelationReason(rule="shared_flow_key", detail="<b>injected</b>")
        ]
    )
    result = _make_success_result(findings=[finding])
    html = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    assert "<b>injected</b>" not in html


# --- honesty: report never fabricates a claim beyond what the model states ---


def test_report_never_claims_compromise_or_confidence_probability():
    result = _make_success_result(findings=[_make_finding()])
    html = render_html_report(result, filename="capture.pcap", generated_at=_FIXED_TIME)
    lowered = html.lower()
    # The report explicitly DISCLAIMS confirmed compromise/malware/
    # attacker-identity claims - check for the disclaimer, not the
    # absence of the phrase (which would also flag the negation).
    assert "no claim" in lowered and "confirmed compromise" in lowered
    assert "heuristic prioritization score" in lowered
    assert "probabilities of compromise" in lowered


# --- offline: renderer never reaches the network ---


def test_report_renderer_module_has_no_network_calls():
    import app.reporting.report_renderer as renderer_module

    source = open(renderer_module.__file__).read()
    for forbidden in ("requests.", "urllib", "http.client", "socket.", "virustotal", "abuseipdb"):
        assert forbidden not in source.lower(), forbidden
