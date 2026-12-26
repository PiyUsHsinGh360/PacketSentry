"""
Evidence Correlation (Stage 11).

Sits above app.detection - consumes RawDetection[] (the output of
DetectionEngine.run()) and groups related detections into
CorrelatedFinding objects. See app.correlation.correlator's module
docstring for the exact deterministic rules, and
docs/DETECTION_CATALOG.md / docs/DECISION_LOG.md for the full
architectural rationale.
"""
from app.correlation.correlation_model import CorrelatedFinding, CorrelationConfig, CorrelationReason
from app.correlation.correlator import correlate

__all__ = ["CorrelatedFinding", "CorrelationConfig", "CorrelationReason", "correlate"]
