"""
API response schemas (Stage 14).

These are the sanitized, HTTP-facing representations of Stage 13's
`AnalysisResult`. `Finding`, `ProcessingStatistics`, and
`DetectorExecutionError` are reused directly rather than re-declared -
Stage 12/13 already designed them as the stable, JSON-safe contract a
future API/UI should consume (see their own module docstrings), so
duplicating their fields here would add risk of drift with no benefit.

The one deliberate difference from `AnalysisResult`: `filename`
replaces `AnalysisResult.input.path`. The server's internal temporary
upload path must never reach a client - only the client-supplied
original filename is returned.
"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from app.analysis.analysis_model import AnalysisStatus, ProcessingStatistics
from app.detection.engine import DetectorExecutionError
from app.findings.finding_model import Finding


class ErrorDetail(BaseModel):
    """Machine-readable error body for a non-2xx `/api/v1/analyze` response.

    `code` mirrors `app.ingestion.errors.IngestionErrorCode` for
    ingestion-classified failures, or a small fixed set of API-level
    codes (e.g. `INTERNAL_ERROR`) for failures the ingestion layer
    never sees. `message` is always a human-readable, already-sanitized
    string - never a raw exception repr or a server filesystem path.
    """

    code: str
    message: str


class AnalyzeResponse(BaseModel):
    """Response body for a successful `POST /api/v1/analyze` call.

    Mirrors `AnalysisResult` for a `SUCCESS` result only - `INVALID_INPUT`
    is surfaced as an HTTP error response (see `routes_analyze.py`)
    rather than as a 200 body carrying a failure status, so clients can
    branch on HTTP status the normal way instead of always inspecting
    a body-level status field.
    """

    status: AnalysisStatus
    filename: str
    capture_format: Optional[str] = None
    statistics: ProcessingStatistics
    findings: list[Finding] = []
    detector_errors: list[DetectorExecutionError] = []
