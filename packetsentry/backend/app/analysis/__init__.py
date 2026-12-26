"""
End-to-End Offline Analysis Orchestration (Stage 13).

The application-level boundary a future REST API, CLI, or UI should
consume: `analyze(path) -> AnalysisResult`. Runs the complete existing
pipeline (ingestion -> normalization -> flows -> features -> detection
-> correlation -> risk scoring / findings) without re-implementing any
layer's logic. See `app.analysis.analyzer`'s module docstring for the
exact contract and docs/DECISION_LOG.md for the architectural
rationale.
"""
from app.analysis.analysis_model import (
    AnalysisResult,
    AnalysisStatus,
    IngestionErrorSummary,
    InputMetadata,
    ProcessingStatistics,
)
from app.analysis.analyzer import analyze, build_default_registry

__all__ = [
    "analyze",
    "build_default_registry",
    "AnalysisResult",
    "AnalysisStatus",
    "IngestionErrorSummary",
    "InputMetadata",
    "ProcessingStatistics",
]
