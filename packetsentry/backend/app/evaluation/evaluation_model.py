"""
Evaluation report models (Stage 16).

These describe MEASUREMENT of detector behavior against a labeled
corpus - never a detection verdict, never a change to any detector's
actual threshold or logic. A `DetectorMetrics.precision`/`.recall`
answers "how well did this detector's CURRENT configuration perform
against these labeled cases", not "is this threshold correct" -
interpreting or acting on that number is left to a human, exactly
like `docs/DETECTION_CATALOG.md` describes this harness's purpose.
"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from app.detection.detector_base import FeatureSet


class LabeledCase(BaseModel):
    """
    One synthetic, ground-truth-labeled scenario: a `FeatureSet` (the
    same input every real detector already consumes) plus the set of
    detector IDs that SHOULD fire at least one `RawDetection` for it.

    An empty `expected_positive_detector_ids` is a valid, common case:
    a benign scenario where NO detector should fire. Any detector that
    fires anyway is a false positive for that case.
    """

    name: str
    description: str
    feature_set: FeatureSet
    expected_positive_detector_ids: frozenset[str] = frozenset()

    model_config = {"arbitrary_types_allowed": True}


class DetectorMetrics(BaseModel):
    """
    Aggregated true/false positive/negative counts and derived
    precision/recall/F1 for one detector across an entire labeled
    corpus. `precision`/`recall`/`f1` are `None` (never `0.0` or a
    fabricated value) when their denominator is genuinely zero -
    e.g. a detector that never had a single case where it was
    expected to fire has an undefined recall, not a recall of zero.
    """

    detector_id: str
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0

    precision: Optional[float] = None
    recall: Optional[float] = None
    f1: Optional[float] = None

    @property
    def total_cases(self) -> int:
        return self.true_positives + self.false_positives + self.false_negatives + self.true_negatives


class EvaluationReport(BaseModel):
    """
    Complete result of running `evaluate_detectors()` over a labeled
    corpus: per-detector metrics plus the corpus size. Every
    registered detector appears exactly once in `detector_metrics`,
    even one with zero relevant cases (see `DetectorMetrics` above for
    why that yields `None` metrics rather than a misleading `0.0`).
    """

    case_count: int
    detector_metrics: list[DetectorMetrics]
