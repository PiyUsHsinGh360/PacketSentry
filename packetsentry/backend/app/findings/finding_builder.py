"""
Finding Builder (Stage 12).

`build_findings()` is the single entry point: converts every
`CorrelatedFinding` (Stage 11's output) into exactly one `Finding`,
using the pure scoring functions in `risk_scorer.py`. Never re-groups,
re-correlates, or re-runs detection - a strict 1:1 mapping, reusing
`CorrelatedFinding.finding_id` verbatim (no second identity system).

Deterministic: `CorrelatedFinding`s already arrive in a deterministic
order from `correlate()` (see app.correlation.correlator), and this
module performs no re-sorting of the finding list itself - only sorts
values WITHIN each finding (hosts, flow keys, packet indices) for
stable output.
"""
from __future__ import annotations

from typing import Optional

from app.correlation.correlation_model import CorrelatedFinding
from app.findings.finding_model import Finding, RiskScoreBreakdown
from app.findings.risk_scorer import (
    CATEGORY_LIMITATIONS,
    RiskScoringConfig,
    compute_base_strength,
    compute_correlation_bonus,
    compute_evidence_confidence,
    compute_scope_bonus,
    compute_sustained_bonus,
    compute_supporting_bonus,
    clamp_score,
    score_to_severity,
)


def build_findings(
    correlated_findings: list[CorrelatedFinding], config: Optional[RiskScoringConfig] = None
) -> list[Finding]:
    """Convert every `CorrelatedFinding` into a `Finding`, preserving
    input order (already deterministic from the correlator)."""
    config = config or RiskScoringConfig()
    return [_build_finding(cf, config) for cf in correlated_findings]


def _build_finding(correlated_finding: CorrelatedFinding, config: RiskScoringConfig) -> Finding:
    detector_ids = sorted({d.detector_id for d in correlated_finding.detections})
    base_strength, dominant_id, category = compute_base_strength(detector_ids, config)

    supporting_bonus = compute_supporting_bonus(len(detector_ids), config)
    correlation_bonus = compute_correlation_bonus(correlated_finding.is_correlated, config)

    hosts = sorted({h for d in correlated_finding.detections for h in d.affected_hosts})
    scope_bonus = compute_scope_bonus(len(hosts), config)

    sustained_bonus = compute_sustained_bonus(correlated_finding.observed_at_range, config)

    raw_total = base_strength + supporting_bonus + correlation_bonus + scope_bonus + sustained_bonus
    clamped = clamp_score(raw_total)
    severity = score_to_severity(clamped)

    correlation_rules = {r.rule for r in correlated_finding.correlation_reasons}
    confidence = compute_evidence_confidence(correlated_finding.is_correlated, correlation_rules, base_strength)

    flow_keys = sorted({fk for d in correlated_finding.detections for fk in d.affected_flow_keys})
    packet_indices = sorted({p for d in correlated_finding.detections for p in d.evidence_packet_indices})

    categories_present = sorted(
        {compute_base_strength([did], config)[2] for did in detector_ids}
    )
    limitations = sorted(
        {CATEGORY_LIMITATIONS[c] for c in categories_present if c in CATEGORY_LIMITATIONS}
    )

    breakdown = RiskScoreBreakdown(
        base_evidence_strength=base_strength,
        supporting_evidence_bonus=supporting_bonus,
        correlation_bonus=correlation_bonus,
        scope_bonus=scope_bonus,
        sustained_activity_bonus=sustained_bonus,
        raw_total=raw_total,
        clamped_score=clamped,
    )

    title = _build_title(categories_present, correlated_finding.primary_host)
    explanation = _build_explanation(
        clamped, severity.value, detector_ids, correlated_finding
    )

    return Finding(
        finding_id=correlated_finding.finding_id,
        title=title,
        category=category,
        severity=severity,
        risk_score=clamped,
        risk_score_breakdown=breakdown,
        evidence_confidence=confidence,
        detector_ids=detector_ids,
        supporting_detection_count=len(correlated_finding.detections),
        primary_host=correlated_finding.primary_host,
        affected_hosts=hosts,
        affected_flow_keys=flow_keys,
        evidence_packet_indices=packet_indices,
        observed_at_range=correlated_finding.observed_at_range,
        explanation=explanation,
        limitations=limitations,
        correlation_reasons=list(correlated_finding.correlation_reasons),
        detections=list(correlated_finding.detections),
    )


def _build_title(categories_present: list[str], primary_host: Optional[str]) -> str:
    readable = [c.replace("_", " ").title() for c in categories_present]
    subject = f" — {primary_host}" if primary_host else " — multiple hosts"
    if len(readable) == 1:
        return f"{readable[0]}{subject}"
    return f"Correlated {', '.join(readable)}{subject}"


def _build_explanation(
    risk_score: int, severity: str, detector_ids: list[str], correlated_finding: CorrelatedFinding
) -> str:
    return (
        f"Risk score {risk_score} ({severity}). Supported by "
        f"{len(correlated_finding.detections)} detection(s) "
        f"({', '.join(detector_ids)}). {correlated_finding.explanation} "
        f"Score reflects observed behavioral evidence strength via "
        f"PacketSentry's internal heuristic prioritization model; it is "
        f"NOT a probability of compromise, malware, or attacker success."
    )
