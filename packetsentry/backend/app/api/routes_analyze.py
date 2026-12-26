"""
API routes for the analysis boundary (Stage 14 + Stage 15).

Stage 14: `POST /api/v1/analyze` returns a JSON `AnalyzeResponse`.
Stage 15: `POST /api/v1/analyze/report` reuses the exact same upload/
error-handling path and returns an HTML investigation report instead
(see `app/reporting/report_renderer.py`).

Both routes are thin HTTP adapters over the existing application-level
`analyze()` boundary (Stage 13, `app/analysis/analyzer.py`). All
shared upload handling, temporary-file lifecycle, and HTTP error
mapping lives in one place - `_analyze_uploaded_file()` - so the two
routes cannot silently drift apart on error behavior. Neither route
imports the detection engine, any individual detector, the
correlation module, or the finding-construction module directly - see
`docs/DECISION_LOG.md` ADR-025 for why this separation matters for a
future UI that should depend on this API contract, not on engine
internals.
"""
from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from fastapi.responses import HTMLResponse

from app.analysis.analysis_model import AnalysisResult, AnalysisStatus
from app.analysis.analyzer import analyze
from app.api.schemas import AnalyzeResponse, ErrorDetail
from app.config import get_settings
from app.ingestion.errors import IngestionErrorCode
from app.reporting.report_renderer import render_html_report

logger = logging.getLogger(__name__)

router = APIRouter()

# Streamed in fixed-size chunks so an oversized upload is rejected
# while it is still being written to disk, instead of only after the
# whole file has already landed on disk. Uses the SAME configured
# limit `app.ingestion.validators.validate_capture` itself enforces
# (`Settings.max_capture_file_size_bytes`) - never a second,
# undocumented number.
_UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MiB

# Ingestion failure codes a client can actually cause by uploading a
# particular file, mapped to the HTTP status that best describes it.
# FILE_NOT_FOUND/UNREADABLE_FILE are deliberately absent - the server
# alone controls the temporary file's path, so a client can never
# trigger them through normal use; if they occur, that is an internal
# failure (see the `_INGESTION_ERROR_STATUS.get(..., 500)` fallback
# below), not a client input error.
_INGESTION_ERROR_STATUS: dict[IngestionErrorCode, int] = {
    IngestionErrorCode.OVERSIZED_CAPTURE: status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
    IngestionErrorCode.UNSUPPORTED_FORMAT: status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
    IngestionErrorCode.CORRUPTED_CAPTURE: status.HTTP_422_UNPROCESSABLE_ENTITY,
    IngestionErrorCode.EMPTY_CAPTURE: status.HTTP_422_UNPROCESSABLE_ENTITY,
}

# Deliberately generic, client-safe messages - never the raw
# `IngestionError.message`, which may embed the server's internal
# temporary file path (e.g. the FILE_NOT_FOUND message format is
# "No file found at '{path}'").
_INGESTION_ERROR_MESSAGES: dict[IngestionErrorCode, str] = {
    IngestionErrorCode.OVERSIZED_CAPTURE: "The uploaded file exceeds the maximum allowed capture size.",
    IngestionErrorCode.UNSUPPORTED_FORMAT: "The uploaded file is not a recognized PCAP or PCAPNG capture.",
    IngestionErrorCode.CORRUPTED_CAPTURE: "The uploaded capture is structurally corrupted or truncated.",
    IngestionErrorCode.EMPTY_CAPTURE: "The uploaded capture contains no packets.",
}

_INTERNAL_ERROR_DETAIL = ErrorDetail(
    code="INTERNAL_ERROR",
    message="An unexpected error occurred while analyzing the capture.",
)

# Generic, client-safe stand-in for a per-detector failure message.
# `DetectionEngine.run()` isolates one detector's exception from the
# rest of the run (see app/detection/engine.py) but preserves the raw
# `str(exception)` for internal/developer visibility. That raw text
# was never written with an HTTP client as its audience - unlike
# `IngestionError`, whose messages are deliberately pre-sanitized at
# the source, an arbitrary Python exception string is NOT a designed,
# reviewed, client-safe contract. `detector_id` and `error_type`
# (an exception class name, e.g. "RuntimeError") are safe to return
# as-is: neither ever embeds file paths, packet content, or any other
# server/runtime internal detail.
_DETECTOR_ERROR_CLIENT_MESSAGE = (
    "This detector failed to complete and its results are unavailable "
    "for this analysis. Other detectors' findings are unaffected."
)


def _sanitize_detector_errors(errors: list) -> list:
    """Return client-safe copies of `AnalysisResult.detector_errors`.

    Keeps `detector_id`/`error_type` (safe, useful for triage) but
    replaces `message` - which is `str(exception)` from arbitrary,
    unreviewed detector-internal failure text - with a fixed, generic
    message. Mirrors the same sanitize-before-returning-to-a-client
    principle `_INGESTION_ERROR_MESSAGES` already applies to ingestion
    failures immediately above.
    """
    return [
        error.model_copy(update={"message": _DETECTOR_ERROR_CLIENT_MESSAGE})
        for error in errors
    ]


@router.post(
    "/analyze",
    response_model=AnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze an uploaded PCAP/PCAPNG capture",
)
async def analyze_capture(file: UploadFile = File(...)) -> AnalyzeResponse:
    """
    Accept a single PCAP/PCAPNG upload, run it through the existing
    `analyze()` application boundary, and return a sanitized JSON
    representation of the resulting `AnalysisResult`.
    """
    result = await _analyze_uploaded_file(file)
    return AnalyzeResponse(
        status=result.status,
        filename=file.filename or "upload",
        capture_format=result.input.capture_format,
        statistics=result.statistics,
        findings=result.findings,
        detector_errors=_sanitize_detector_errors(result.detector_errors),
    )


@router.post(
    "/analyze/report",
    response_class=HTMLResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze an uploaded PCAP/PCAPNG capture and return an HTML report",
)
async def analyze_capture_report(file: UploadFile = File(...)) -> HTMLResponse:
    """
    Accept a single PCAP/PCAPNG upload, run it through the exact same
    `analyze()` boundary and error handling as `POST /api/v1/analyze`,
    and return a static HTML investigation report (Stage 15) instead
    of the JSON `AnalyzeResponse`. Uses the same upload validation and
    error mapping as the JSON endpoint - a file that is rejected by
    one is rejected identically by the other.
    """
    result = await _analyze_uploaded_file(file)
    html = render_html_report(result, filename=file.filename or "upload")
    return HTMLResponse(content=html, status_code=status.HTTP_200_OK)


async def _analyze_uploaded_file(file: UploadFile) -> AnalysisResult:
    """
    Shared upload/temp-file/error-handling path for both routes above.

    The upload is streamed to a uniquely named temporary file (never a
    predictable or client-supplied path) and always removed afterward
    - on success, on a handled ingestion error, and on an unexpected
    exception alike. Raises `HTTPException` for every handled failure
    mode (oversized upload, invalid/corrupted/empty capture, or an
    unexpected internal error); only ever returns a `SUCCESS`
    `AnalysisResult` to its caller.
    """
    settings = get_settings()

    tmp_fd, tmp_path_str = tempfile.mkstemp(
        suffix=".pcap", prefix="packetsentry_upload_"
    )
    tmp_path = Path(tmp_path_str)

    try:
        await _stream_upload_to_disk(file, tmp_fd, settings.max_capture_file_size_bytes)
    except HTTPException:
        tmp_path.unlink(missing_ok=True)
        raise
    except Exception:
        logger.exception("Failed to persist an uploaded capture to a temporary file.")
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL.model_dump(),
        )
    finally:
        await file.close()

    try:
        result = analyze(tmp_path)
    except Exception:
        # analyze() itself never raises for invalid/corrupted input -
        # any exception reaching here is a genuine, unexpected
        # internal failure, not a client input problem.
        logger.exception("Unexpected failure while analyzing an uploaded capture.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL.model_dump(),
        )
    finally:
        tmp_path.unlink(missing_ok=True)

    if result.status == AnalysisStatus.INVALID_INPUT:
        raise _ingestion_error_to_http(result)

    return result


async def _stream_upload_to_disk(file: UploadFile, tmp_fd: int, max_bytes: int) -> None:
    """Write `file` to the already-open file descriptor `tmp_fd` in
    fixed-size chunks, raising HTTP 413 the moment the configured size
    limit is exceeded rather than after the entire upload has already
    been written to disk."""
    bytes_written = 0
    with os.fdopen(tmp_fd, "wb") as tmp_file:
        while True:
            chunk = await file.read(_UPLOAD_CHUNK_BYTES)
            if not chunk:
                break
            bytes_written += len(chunk)
            if bytes_written > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=ErrorDetail(
                        code=IngestionErrorCode.OVERSIZED_CAPTURE.value,
                        message=_INGESTION_ERROR_MESSAGES[IngestionErrorCode.OVERSIZED_CAPTURE],
                    ).model_dump(),
                )
            tmp_file.write(chunk)


def _ingestion_error_to_http(result) -> HTTPException:
    """Map an `AnalysisResult(status=INVALID_INPUT)` to a sanitized
    `HTTPException`, using the SAME `IngestionErrorCode` the ingestion
    layer already assigned - never re-classifying the failure."""
    error = result.ingestion_error
    if error is None:
        return HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=ErrorDetail(
                code="UNKNOWN_INGESTION_ERROR",
                message="The uploaded capture could not be processed.",
            ).model_dump(),
        )

    try:
        code = IngestionErrorCode(error.code)
    except ValueError:
        code = None

    http_status = _INGESTION_ERROR_STATUS.get(code, status.HTTP_500_INTERNAL_SERVER_ERROR)
    message = _INGESTION_ERROR_MESSAGES.get(
        code, "The uploaded capture could not be processed."
    )
    return HTTPException(
        status_code=http_status,
        detail=ErrorDetail(code=error.code, message=message).model_dump(),
    )