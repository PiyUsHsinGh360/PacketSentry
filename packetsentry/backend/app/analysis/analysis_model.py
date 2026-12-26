"""
Analysis Result models (Stage 13).

The top-level contract a future API/CLI/UI/exporter consumes -
everything downstream of `analyze()` should need nothing but an
`AnalysisResult`, never the individual pipeline layers directly.

Honesty rules mirrored from every lower layer: `AnalysisResult` never
converts a genuine failure into something that looks successful, never
fabricates a value for something the pipeline didn't actually observe,
and clearly distinguishes "the input itself was invalid" (fatal,
`status=INVALID_INPUT`, nothing downstream ran) from "the input was
valid and fully processed, and simply produced zero findings" (a
completely normal, honest `status=SUCCESS` outcome - most captures are
not attacks).
"""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel

from app.detection.engine import DetectorExecutionError
from app.findings.finding_model import Finding


class AnalysisStatus(str, Enum):
    """
    Only two states - deliberately not a larger state machine:

    - SUCCESS: ingestion, normalization, flow reconstruction, feature
      extraction, detection, correlation, and finding construction all
      ran to completion. `findings` may legitimately be an empty list
      - that is a normal, honest result, not a failure. Individual
      detector failures do NOT change this status (see
      `AnalysisResult.detector_errors` - the same non-fatal isolation
      DetectionEngine itself already implements, reused here rather
      than re-invented).
    - INVALID_INPUT: the capture file itself failed validation (not
      found, unreadable, oversized, unsupported format, corrupted, or
      structurally empty) - nothing downstream of ingestion ran at
      all. See `AnalysisResult.ingestion_error` for the specific
      reason.
    """

    SUCCESS = "SUCCESS"
    INVALID_INPUT = "INVALID_INPUT"


class IngestionErrorSummary(BaseModel):
    """A JSON-safe summary of an `app.ingestion.errors.IngestionError`
    (which is a plain Exception, not a pydantic model, so cannot be
    embedded directly in a result object)."""

    code: str
    message: str


class InputMetadata(BaseModel):
    path: str
    # Only set once ingestion has determined the format successfully -
    # None (never guessed) when validation failed before reaching that
    # point.
    capture_format: Optional[str] = None


class ProcessingStatistics(BaseModel):
    """
    Counts observed at each pipeline stage - never fabricated, always
    exactly what each layer actually reported. Present even for a
    SUCCESS result with zero findings, so a caller can distinguish
    "nothing suspicious happened in 50,000 packets" from "something
    went wrong and almost nothing was processed".
    """

    total_packets_read: int = 0
    successfully_normalized_packets: int = 0
    malformed_packets_skipped: int = 0
    flow_count: int = 0
    arp_observation_count: int = 0
    host_count: int = 0
    window_count: int = 0
    raw_detection_count: int = 0
    correlated_finding_count: int = 0
    finding_count: int = 0


class AnalysisResult(BaseModel):
    """
    The single, stable top-level result of `analyze()`. A future REST
    API, CLI, or UI should be able to consume exactly this object and
    nothing lower-level - it never needs to know how PCAP parsing,
    flow reconstruction, detection, correlation, or risk scoring work.
    """

    status: AnalysisStatus
    input: InputMetadata
    statistics: ProcessingStatistics = ProcessingStatistics()
    findings: list[Finding] = []
    # Non-fatal per-detector failures (DetectionEngine's own existing
    # isolation model, reused verbatim - not re-invented here). Their
    # presence does NOT change `status` away from SUCCESS; a failure
    # in one detector must never hide valid results from the other five.
    detector_errors: list[DetectorExecutionError] = []
    # Set only when status is INVALID_INPUT - None otherwise (never a
    # fabricated placeholder error on a successful result).
    ingestion_error: Optional[IngestionErrorSummary] = None
