"""
API route for detector evaluation visibility (Stage 26).

`GET /api/v1/evaluation` is a thin, read-only HTTP adapter over the
existing Stage 16 evaluation harness (`app/evaluation/`). It does not
compute, duplicate, or reinterpret any metric - it constructs the
same default registry `app.analysis.analyzer.build_default_registry()`
already assembles, runs the same built-in labeled corpus
`app.evaluation.labeled_cases.build_default_corpus()` already defines,
through the same `app.evaluation.evaluator.evaluate_detectors()`
every other consumer (this project's own test suite) already calls,
and returns the resulting `EvaluationReport` directly as JSON.

This route is intentionally the ONLY new backend surface added by
Stage 26. No detector, threshold, correlation, scoring, or evaluation
methodology is touched or modified. `evaluate_detectors()` never
mutates the registry or any detector it is given (see its own
docstring and `docs/DECISION_LOG.md` ADR-027) - this route runs it
fresh on every request, which is safe and correspondingly cheap: the
built-in corpus is 12 small, synthetic, in-memory `FeatureSet` cases
with no file I/O, so no caching is needed for this to stay fast.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, status

from app.analysis.analyzer import build_default_registry
from app.api.schemas import ErrorDetail
from app.evaluation.evaluation_model import EvaluationReport
from app.evaluation.evaluator import evaluate_detectors
from app.evaluation.labeled_cases import build_default_corpus

logger = logging.getLogger(__name__)

router = APIRouter()

_INTERNAL_ERROR_DETAIL = ErrorDetail(
    code="INTERNAL_ERROR",
    message="An unexpected error occurred while running the evaluation harness.",
)


@router.get(
    "/evaluation",
    response_model=EvaluationReport,
    status_code=status.HTTP_200_OK,
    summary="Run the existing detector evaluation harness and return its report",
)
async def get_evaluation_report() -> EvaluationReport:
    """
    Read-only. Accepts no request body and no client-supplied
    configuration - the corpus and registry are always the project's
    own built-in defaults, never anything the client can influence.
    `EvaluationReport`/`DetectorMetrics` (see
    `app/evaluation/evaluation_model.py`) already contain no
    filesystem paths or internal exception text, so - unlike
    `routes_analyze.py` - no field-level sanitization is needed before
    this model crosses the HTTP boundary; only an unexpected failure
    inside the harness itself is caught and mapped to a generic,
    sanitized 500, exactly like `routes_analyze.py`'s own internal-
    error handling.
    """
    try:
        registry = build_default_registry()
        cases = build_default_corpus()
        return evaluate_detectors(cases, registry)
    except Exception:
        logger.exception("Unexpected failure while running the evaluation harness.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL.model_dump(),
        )
