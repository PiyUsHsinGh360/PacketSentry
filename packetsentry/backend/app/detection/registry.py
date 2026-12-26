"""
Detector registry.

Holds registered detectors in registration order (deterministic
execution order - never re-sorted). Duplicate `detector_id`
registration is an explicit error, never a silent overwrite.
"""
from __future__ import annotations

from app.detection.detector_base import Detector


class DuplicateDetectorError(Exception):
    """Raised when a detector_id is registered more than once."""

    def __init__(self, detector_id: str) -> None:
        self.detector_id = detector_id
        super().__init__(f"Detector '{detector_id}' is already registered.")


class DetectorRegistry:
    """Simple, deterministic detector registry. No global state - each
    instance is independent, so tests never leak registrations into
    each other."""

    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}
        self._order: list[str] = []

    def register(self, detector: Detector) -> None:
        detector_id = detector.metadata.detector_id
        if detector_id in self._detectors:
            raise DuplicateDetectorError(detector_id)
        self._detectors[detector_id] = detector
        self._order.append(detector_id)

    def get(self, detector_id: str) -> Detector | None:
        return self._detectors.get(detector_id)

    def list_detectors(self) -> list[Detector]:
        """Registered detectors in deterministic registration order."""
        return [self._detectors[detector_id] for detector_id in self._order]

    def __len__(self) -> int:
        return len(self._order)

    def __contains__(self, detector_id: str) -> bool:
        return detector_id in self._detectors
