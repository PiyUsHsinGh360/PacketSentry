"""
Analysis Orchestrator (Stage 13).

`analyze(path)` is the single, stable application-level entry point: it
runs a PCAP/PCAPNG file through the ENTIRE existing offline pipeline -
ingestion -> normalization -> flow reconstruction -> feature extraction
(flow, host, window, ARP) -> detection (all 6 registered detectors) ->
evidence correlation -> risk scoring / finding construction - and
returns one `AnalysisResult`. It reuses every existing layer's public
entry point exactly as-is; it does not re-implement, duplicate, or
modify any detection, correlation, or scoring logic.

Split into two functions for testability without a real capture file
on disk (every other stage in this codebase tests against synthetic
objects, never real PCAPs - this preserves that property):

- `analyze(path, ...)` - the public, file-based entry point. Handles
  ingestion/validation and wraps any `IngestionError` into a
  structured `AnalysisResult(status=INVALID_INPUT)` rather than
  letting the exception propagate or silently producing a
  success-looking empty result.
- `_analyze_normalized_results(normalized_results, ...)` - the
  file-independent core: everything from flow reconstruction onward,
  operating on an already-obtained `list[NormalizationResult]`. This
  is what most of this module's own tests call directly.

MEMORY NOTE: `normalize_capture()` is a streaming generator by design
(see its own docstring) so a single downstream consumer never needs
the whole capture in memory at once. This orchestrator DOES
materialize the full `list[NormalizationResult]` up front, because two
independent downstream consumers each need their own full pass over
it - flow reconstruction (`reconstruct_flows`) and ARP observation
extraction (`extract_arp_observations`, which needs `Packet` objects
that never become part of any Flow - see docs/DECISION_LOG.md ADR-020).
This is a deliberate, documented trade-off specific to this
orchestration layer needing two passes, not a regression in the
underlying ingestion/normalization layers, which remain streaming-
capable end to end. For very large captures this is a real, honest
memory-scaling limitation of this stage - not hidden.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.analysis.analysis_model import (
    AnalysisResult,
    AnalysisStatus,
    IngestionErrorSummary,
    InputMetadata,
    ProcessingStatistics,
)
from app.correlation import CorrelationConfig, correlate
from app.detection.detector_base import DetectorConfig, FeatureSet
from app.detection.detectors import (
    ArpSpoofingDetector,
    BeaconingDetector,
    BruteForceDetector,
    DnsTunnelingDetector,
    PortScanDetector,
    SuspiciousOutboundDetector,
)
from app.detection.engine import DetectionEngine
from app.detection.registry import DetectorRegistry
from app.features.arp_features import extract_arp_observations
from app.features.flow_features import extract_flow_features
from app.features.host_features import extract_host_features
from app.features.window_features import extract_window_features
from app.findings import RiskScoringConfig, build_findings
from app.flows.flow_reconstructor import reconstruct_flows
from app.ingestion.errors import IngestionError
from app.normalization.result import NormalizationResult


def build_default_registry() -> DetectorRegistry:
    """
    Construct a `DetectorRegistry` with all six existing detectors
    registered - the same wiring every detector's own test file
    already does inline. This is assembly, not detection logic: no
    detector's behavior is touched or duplicated here.
    """
    registry = DetectorRegistry()
    for detector in (
        PortScanDetector(),
        DnsTunnelingDetector(),
        BeaconingDetector(),
        BruteForceDetector(),
        SuspiciousOutboundDetector(),
        ArpSpoofingDetector(),
    ):
        registry.register(detector)
    return registry


def analyze(
    path: str | Path,
    registry: Optional[DetectorRegistry] = None,
    detector_configs: Optional[dict[str, DetectorConfig]] = None,
    correlation_config: Optional[CorrelationConfig] = None,
    risk_config: Optional[RiskScoringConfig] = None,
    window_seconds: Optional[float] = None,
) -> AnalysisResult:
    """
    Run the complete offline PacketSentry pipeline against the capture
    file at `path`. Never raises for an invalid/unreadable/corrupted/
    empty capture - that is reported as
    `AnalysisResult(status=INVALID_INPUT, ingestion_error=...)`,
    exactly as `app.ingestion.validators.validate_capture` classified
    it, never converted into a misleading success-looking result.
    """
    path = Path(path)

    # Imported here (not at module top) so a caller that only ever
    # uses `_analyze_normalized_results` directly (as most of this
    # module's own tests do) never needs Scapy/ingestion importable.
    from app.ingestion.validators import validate_capture
    from app.normalization.service import normalize_capture

    try:
        capture_format = validate_capture(path)
    except IngestionError as exc:
        return AnalysisResult(
            status=AnalysisStatus.INVALID_INPUT,
            input=InputMetadata(path=str(path)),
            ingestion_error=IngestionErrorSummary(code=exc.code.value, message=exc.message),
        )

    normalized_results = list(normalize_capture(path))

    return _analyze_normalized_results(
        normalized_results,
        path=str(path),
        capture_format=capture_format.value,
        registry=registry,
        detector_configs=detector_configs,
        correlation_config=correlation_config,
        risk_config=risk_config,
        window_seconds=window_seconds,
    )


def _analyze_normalized_results(
    normalized_results: list[NormalizationResult],
    path: str = "",
    capture_format: Optional[str] = None,
    registry: Optional[DetectorRegistry] = None,
    detector_configs: Optional[dict[str, DetectorConfig]] = None,
    correlation_config: Optional[CorrelationConfig] = None,
    risk_config: Optional[RiskScoringConfig] = None,
    window_seconds: Optional[float] = None,
) -> AnalysisResult:
    """
    The file-independent core of `analyze()`: everything from flow
    reconstruction through finding construction, given an
    already-obtained `list[NormalizationResult]`. Deterministic: every
    function this calls (`reconstruct_flows`, `extract_*_features`,
    `DetectionEngine.run`, `correlate`, `build_findings`) is itself
    deterministic, and this function introduces no additional sorting,
    randomness, or wall-clock dependence of its own.
    """
    registry = registry or build_default_registry()

    successful = [r for r in normalized_results if r.success]
    packets = [r.packet for r in successful if r.packet is not None]

    flows = list(reconstruct_flows(normalized_results))
    flow_features = [extract_flow_features(f) for f in flows]
    host_features = extract_host_features(flows)
    window_features = extract_window_features(flows, window_seconds)
    arp_observations = extract_arp_observations(packets)

    feature_set = FeatureSet(
        flow_features=flow_features,
        host_features=host_features,
        window_features=window_features,
        arp_observations=arp_observations,
    )

    engine = DetectionEngine(registry, configs=detector_configs)
    run_result = engine.run(feature_set)

    correlated_findings = correlate(run_result.detections, correlation_config)
    findings = build_findings(correlated_findings, risk_config)

    statistics = ProcessingStatistics(
        total_packets_read=len(normalized_results),
        successfully_normalized_packets=len(successful),
        malformed_packets_skipped=len(normalized_results) - len(successful),
        flow_count=len(flows),
        arp_observation_count=len(arp_observations),
        host_count=len(host_features),
        window_count=len(window_features),
        raw_detection_count=len(run_result.detections),
        correlated_finding_count=len(correlated_findings),
        finding_count=len(findings),
    )

    return AnalysisResult(
        status=AnalysisStatus.SUCCESS,
        input=InputMetadata(path=path, capture_format=capture_format),
        statistics=statistics,
        findings=findings,
        detector_errors=run_result.errors,
    )
