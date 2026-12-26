"""
Risk Scoring + Security Finding Construction (Stage 12).

Sits above app.correlation - consumes CorrelatedFinding[] (the output
of app.correlation.correlate()) and produces Finding[]: each enriched
with a deterministic risk score, severity, and evidence confidence.
Never re-runs detection or re-groups correlated findings - a strict
1:1 mapping. See app.findings.risk_scorer's module docstring for the
exact scoring rules and docs/DECISION_LOG.md for the full rationale.
"""
from app.findings.finding_builder import build_findings
from app.findings.finding_model import (
    EvidenceConfidence,
    Finding,
    RiskScoreBreakdown,
    Severity,
)
from app.findings.risk_scorer import RiskScoringConfig

__all__ = [
    "build_findings",
    "Finding",
    "RiskScoreBreakdown",
    "Severity",
    "EvidenceConfidence",
    "RiskScoringConfig",
]
