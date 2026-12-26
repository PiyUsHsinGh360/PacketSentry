"""
Evidence Correlation models (Stage 11).

Sits ABOVE the detection layer, never inside it: consumes
`RawDetection` objects already produced by `DetectionEngine.run()` -
never Scapy, never raw packets, never Flow/Feature internals, and
never re-derives anything the detectors already computed. A
`CorrelatedFinding` never fabricates severity, confidence, ATT&CK
mapping, attacker identity, or compromise/malware claims - it only
states which detections were found related and exactly why, in the
detections' own words plus a small amount of correlation-specific
bookkeeping. Every underlying `RawDetection` is preserved in full
(never discarded or summarized away) so a finding is always traceable
back to its original evidence.
"""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel

from app.detection.detector_base import RawDetection


class CorrelationConfig(BaseModel):
    """
    Correlation thresholds. Deliberately minimal - see
    docs/DECISION_LOG.md for why only one threshold is exposed.
    """

    # Two detections sharing the same primary host (affected_hosts[0])
    # are only correlated if their observed_at timestamps also fall
    # within this many seconds of each other - same host alone, with
    # no temporal bound, would over-correlate two clearly unrelated
    # behaviors from a long capture into one artificial finding.
    temporal_correlation_window_seconds: float = 300.0


class CorrelationReason(BaseModel):
    """One specific, explainable reason two detections were linked.
    `rule` is a stable machine-readable identifier; `detail` names the
    actual shared evidence (never just "they seemed related")."""

    rule: str
    detail: str


class CorrelatedFinding(BaseModel):
    """
    A group of one or more `RawDetection`s that either share direct
    evidence (flow keys, packet indices) or the same source host
    within a bounded time window. A finding with exactly one member is
    an UNCORRELATED detection - stated explicitly as such, not hidden -
    included so every input detection is accounted for exactly once
    across the returned findings (a complete partition, never a lossy
    subset).

    Never a scored/ATT&CK-mapped/severity-assigned object - that is an
    explicitly later layer. This only answers "which detections belong
    together, and why", never "how bad is this" or "who did this".
    """

    finding_id: str
    detections: list[RawDetection]
    correlation_reasons: list[CorrelationReason]
    detector_ids: list[str]
    # Only set when every member detection shares the exact same
    # affected_hosts[0] - None (never guessed/fabricated) otherwise.
    primary_host: Optional[str] = None
    # (min, max) observed_at across members with a value; (None, None)
    # if no member has an observed_at.
    observed_at_range: tuple[Optional[float], Optional[float]] = (None, None)
    explanation: str

    @property
    def is_correlated(self) -> bool:
        """True for a genuine multi-detection correlation; False for a
        singleton finding wrapping one uncorrelated detection."""
        return len(self.detections) > 1

    def model_dump_summary(self) -> dict[str, Any]:
        """A compact, JSON-safe summary (no full nested RawDetection
        objects) - convenient for logging/future API responses without
        re-deriving the same fields elsewhere."""
        return {
            "finding_id": self.finding_id,
            "detector_ids": self.detector_ids,
            "detection_count": len(self.detections),
            "is_correlated": self.is_correlated,
            "primary_host": self.primary_host,
            "observed_at_range": self.observed_at_range,
            "correlation_reasons": [r.model_dump() for r in self.correlation_reasons],
            "explanation": self.explanation,
        }
