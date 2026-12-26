"""
PacketSentry detection engine foundation (Stage 6).

This is the FRAMEWORK only - no real detectors (port scan, DNS
tunneling, beaconing, brute force, suspicious outbound, ARP spoofing)
are implemented here. Those are Stages 7-10, which will implement
`Detector` and call `DetectorRegistry.register()`.

Public surface:

    from app.detection import (
        Detector, DetectorMetadata, DetectorConfig, RawDetection, FeatureSet,
        DetectorRegistry, DuplicateDetectorError,
        DetectionEngine, DetectionRunResult, DetectorExecutionError,
    )
"""
from app.detection.detector_base import (
    Detector,
    DetectorConfig,
    DetectorMetadata,
    FeatureSet,
    RawDetection,
)
from app.detection.engine import DetectionEngine, DetectionRunResult, DetectorExecutionError
from app.detection.registry import DetectorRegistry, DuplicateDetectorError

__all__ = [
    "Detector",
    "DetectorMetadata",
    "DetectorConfig",
    "RawDetection",
    "FeatureSet",
    "DetectorRegistry",
    "DuplicateDetectorError",
    "DetectionEngine",
    "DetectionRunResult",
    "DetectorExecutionError",
]
