"""
Finding models (Stage 12).

A `Finding` is built from exactly one `CorrelatedFinding` (Stage 11) -
enriched with a deterministic risk score, severity, and evidence
confidence, never re-grouping or re-running detection/correlation.
Reuses `CorrelatedFinding.finding_id` directly rather than inventing a
second identity system (see docs/DECISION_LOG.md).

The risk score is a DETERMINISTIC HEURISTIC PRIORITIZATION SCORE, not
a probability of compromise, malware, or attack success - see
`app/findings/risk_scorer.py`'s module docstring for the full
rationale. Nothing in this module or `risk_scorer.py`/
`finding_builder.py` performs MITRE ATT&CK mapping, external
intelligence lookups, or network calls of any kind.
"""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel

from app.correlation.correlation_model import CorrelationReason
from app.detection.detector_base import RawDetection


class Severity(str, Enum):
    """PacketSentry's internal prioritization tiers - derived
    mechanically from `risk_score` in exactly one place
    (`risk_scorer.score_to_severity`), never assigned independently by
    a detector or by hand. These do NOT carry universal cybersecurity
    meaning outside this product."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceConfidence(str, Enum):
    """How DIRECT and CORROBORATED the supporting evidence is - NOT a
    probability of maliciousness, and never assigned merely because
    many detections exist. See `risk_scorer.compute_evidence_confidence`
    for the exact deterministic rule."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class RiskScoreBreakdown(BaseModel):
    """Every component that contributed to `risk_score`, so the exact
    computation is auditable per finding - never a black box. See
    `risk_scorer.py` for what each component means and why it exists."""

    base_evidence_strength: float
    supporting_evidence_bonus: float
    correlation_bonus: float
    scope_bonus: float
    sustained_activity_bonus: float
    raw_total: float  # sum of the above, BEFORE clamping to [0, 100]
    clamped_score: int  # the final risk_score - 0-100, after clamping


class Finding(BaseModel):
    """
    A stable, explainable security finding built from one
    `CorrelatedFinding`. This is the contract a future API/UI layer
    should consume - never re-derive risk/severity itself.

    Never fabricates confirmed compromise, attacker identity, malware
    attribution, or ATT&CK mapping - `explanation` and `limitations`
    exist specifically to keep every claim traceable to real evidence.
    """

    finding_id: str  # reused verbatim from the source CorrelatedFinding.finding_id
    title: str
    category: str  # the dominant contributing detector's category (see risk_scorer)
    severity: Severity
    risk_score: int
    risk_score_breakdown: RiskScoreBreakdown
    evidence_confidence: EvidenceConfidence

    detector_ids: list[str]  # sorted, distinct
    supporting_detection_count: int  # len(detections) - may exceed len(detector_ids) if one detector fired more than once

    primary_host: Optional[str] = None
    affected_hosts: list[str] = []  # union across all member detections, sorted, deduplicated
    affected_flow_keys: list[str] = []  # union, sorted, deduplicated
    evidence_packet_indices: list[int] = []  # union, sorted, deduplicated
    observed_at_range: tuple[Optional[float], Optional[float]] = (None, None)

    explanation: str
    limitations: list[str] = []  # category-specific only - never generic boilerplate repeated on every finding
    correlation_reasons: list[CorrelationReason] = []  # passed through from the source CorrelatedFinding, unchanged

    # The full underlying evidence - never flattened away. A future
    # API/UI can always answer "what caused this finding?" by reading
    # this list, without a second lookup elsewhere.
    detections: list[RawDetection] = []
