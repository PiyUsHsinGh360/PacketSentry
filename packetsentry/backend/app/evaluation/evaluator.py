"""
Evaluator (Stage 16).

`evaluate_detectors()` runs every registered detector against every
`LabeledCase` in a corpus and computes precision/recall/F1 per
detector. This is pure measurement: it calls `DetectionEngine.run()`
- the exact same public entry point `app.analysis.analyzer` itself
uses - once per case, and does not re-implement, wrap, or modify any
detection logic. No detector threshold is read, changed, or tuned
here; this module only counts whether a detector's ALREADY-CONFIGURED
behavior matched the label.
"""
from __future__ import annotations

from typing import Optional

from app.detection.detector_base import DetectorConfig, FeatureSet
from app.detection.engine import DetectionEngine
from app.detection.registry import DetectorRegistry
from app.evaluation.evaluation_model import DetectorMetrics, EvaluationReport, LabeledCase


def evaluate_detectors(
    cases: list[LabeledCase],
    registry: DetectorRegistry,
    detector_configs: Optional[dict[str, DetectorConfig]] = None,
) -> EvaluationReport:
    """
    Run every detector in `registry` against every case in `cases` and
    return an `EvaluationReport`. Deterministic: iterates `cases` in
    the given order, and every detector ID that appears in `registry`
    appears exactly once in the returned `detector_metrics`, sorted by
    `detector_id` so the report itself is order-independent of
    registry internals.
    """
    detector_ids = sorted(d.metadata.detector_id for d in registry.list_detectors())

    # tp/fp/fn/tn counters, one entry per detector_id.
    counts: dict[str, dict[str, int]] = {
        detector_id: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for detector_id in detector_ids
    }

    engine = DetectionEngine(registry, configs=detector_configs)

    for case in cases:
        run_result = engine.run(case.feature_set)
        fired_detector_ids = {detection.detector_id for detection in run_result.detections}

        for detector_id in detector_ids:
            expected = detector_id in case.expected_positive_detector_ids
            fired = detector_id in fired_detector_ids

            if expected and fired:
                counts[detector_id]["tp"] += 1
            elif expected and not fired:
                counts[detector_id]["fn"] += 1
            elif not expected and fired:
                counts[detector_id]["fp"] += 1
            else:
                counts[detector_id]["tn"] += 1

    detector_metrics = [
        _build_metrics(detector_id, counts[detector_id]) for detector_id in detector_ids
    ]

    return EvaluationReport(case_count=len(cases), detector_metrics=detector_metrics)


def _build_metrics(detector_id: str, c: dict[str, int]) -> DetectorMetrics:
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]

    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    f1: Optional[float] = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)

    return DetectorMetrics(
        detector_id=detector_id,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        precision=precision,
        recall=recall,
        f1=f1,
    )
