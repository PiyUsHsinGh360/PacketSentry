"""
Detection execution engine.

Runs every enabled, registered detector against one FeatureSet in
deterministic (registration) order. One detector's exception never
prevents other detectors from running or their results from being
returned - but the failure is never silently swallowed either; it is
captured as a structured DetectorExecutionError the caller can inspect
(and, during development/testing, still surfaces clearly rather than
disappearing into a blanket log-and-ignore).
"""
from __future__ import annotations

from pydantic import BaseModel

from app.detection.detector_base import DetectorConfig, FeatureSet, RawDetection
from app.detection.registry import DetectorRegistry


class DetectorExecutionError(BaseModel):
    detector_id: str
    error_type: str
    message: str


class DetectionRunResult(BaseModel):
    detections: list[RawDetection] = []
    errors: list[DetectorExecutionError] = []


class DetectionEngine:
    """Executes every enabled detector in a DetectorRegistry against a
    FeatureSet. Holds no security logic of its own."""

    def __init__(
        self,
        registry: DetectorRegistry,
        configs: dict[str, DetectorConfig] | None = None,
    ) -> None:
        self._registry = registry
        self._configs = configs or {}

    def run(self, features: FeatureSet) -> DetectionRunResult:
        detections: list[RawDetection] = []
        errors: list[DetectorExecutionError] = []

        for detector in self._registry.list_detectors():
            detector_id = detector.metadata.detector_id
            config = self._configs.get(detector_id, DetectorConfig())

            if not config.enabled:
                continue

            try:
                results = detector.detect(features, config)
                detections.extend(results)
            except Exception as exc:  # noqa: BLE001 - intentional isolation boundary
                errors.append(
                    DetectorExecutionError(
                        detector_id=detector_id,
                        error_type=type(exc).__name__,
                        message=str(exc),
                    )
                )

        return DetectionRunResult(detections=detections, errors=errors)
