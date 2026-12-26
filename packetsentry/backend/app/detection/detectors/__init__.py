"""
Real detector implementations (Stages 7-10).

Stage 7: PortScanDetector.
Stage 8: DnsTunnelingDetector.
Stage 9: BeaconingDetector.
Stage 10: BruteForceDetector, SuspiciousOutboundDetector,
ArpSpoofingDetector.

Detectors here are not auto-registered - the caller constructs a
DetectorRegistry and calls .register(SomeDetector()) explicitly (see
the tests/test_*_detector.py files for the pattern the API layer will
follow).
"""
from app.detection.detectors.arp_spoofing import ArpSpoofingDetector
from app.detection.detectors.beaconing import BeaconingDetector
from app.detection.detectors.brute_force import BruteForceDetector
from app.detection.detectors.dns_tunneling import DnsTunnelingDetector
from app.detection.detectors.port_scan import PortScanDetector
from app.detection.detectors.suspicious_outbound import SuspiciousOutboundDetector

__all__ = [
    "PortScanDetector",
    "DnsTunnelingDetector",
    "BeaconingDetector",
    "BruteForceDetector",
    "SuspiciousOutboundDetector",
    "ArpSpoofingDetector",
]