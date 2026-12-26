"""
Risk scoring (Stage 12).

`risk_score` is a DETERMINISTIC HEURISTIC PRIORITIZATION SCORE (0-100).
It is explicitly NOT: a probability of compromise, a malware
probability, an attack probability, a statistical confidence value, or
any kind of machine-learning output. It exists purely to help an
analyst triage findings by relative observed-evidence strength -
"which of these deserves attention first" - never "how likely is this
to be malicious".

Every function here is pure (no I/O, no randomness, no wall-clock
time) and independently testable - the formula in
`finding_builder.py` is just their composition, not hidden logic of
its own.

DOUBLE-COUNTING: the two dimensions most at risk of over-rewarding
overlapping evidence are handled explicitly:
- `compute_base_strength` takes the MAXIMUM (not the sum) of the
  distinct contributing detectors' base strengths - firing the same
  detector category five times, or having five detectors that all
  reference the same underlying flow, never multiplies this term.
- `compute_supporting_bonus` counts DISTINCT `detector_id`s only (not
  raw detection count - ten `port_scan` detections in one finding
  still count as ONE detector for this purpose) and is capped, so
  additional corroborating detectors have diminishing, bounded
  influence rather than unbounded stacking.
"""
from __future__ import annotations

from typing import Optional

from app.findings.finding_model import EvidenceConfidence, Severity

# --- per-detector heuristic weighting ---
#
# Deliberately owned by this layer, not read from DetectorMetadata:
# a detector's `category` (from DetectorMetadata) is descriptive, not
# a risk weight - detectors are explicitly severity/risk-agnostic (see
# docs/DECISION_LOG.md). This table is the ONE place that heuristic
# weighting decision is made, so it is auditable and testable in
# isolation without constructing real detector instances/registries.
# Values are practical starting heuristics, not empirically validated -
# same honesty as every per-detector threshold default elsewhere in
# this codebase.
#
# detector_id -> (base_strength [0-100], category)
DETECTOR_METADATA: dict[str, tuple[float, str]] = {
    "port_scan": (45.0, "network_scanning"),
    "dns_tunneling": (50.0, "dns_behavior"),
    "beaconing": (45.0, "periodic_communication"),
    "brute_force": (50.0, "credential_access"),
    # Deliberately the lowest base - SuspiciousOutboundDetector
    # explicitly self-describes as a weak, low-confidence triage
    # signal (see its own docstring/docs entry), and that design
    # intent should carry through to scoring, not be erased by it.
    "suspicious_outbound": (20.0, "outbound_communication"),
    "arp_spoofing": (45.0, "network_layer_conflict"),
}

DEFAULT_BASE_STRENGTH = 30.0
DEFAULT_CATEGORY = "unknown"

CATEGORY_LIMITATIONS: dict[str, str] = {
    "network_scanning": (
        "Reflects observed connection-pattern behavior only; does not "
        "confirm attacker intent or successful exploitation."
    ),
    "dns_behavior": (
        "DNS tunneling cannot be conclusively proven from passive "
        "capture metadata alone."
    ),
    "periodic_communication": (
        "Timing regularity alone does not establish malicious "
        "command-and-control; legitimate automated software can be "
        "equally periodic."
    ),
    "credential_access": (
        "Connection-metadata only - PacketSentry performs no payload "
        "inspection and cannot confirm an authentication protocol was "
        "used or its outcome."
    ),
    "outbound_communication": (
        "A low-confidence triage signal only; statistical rarity "
        "within this capture is not evidence of malicious intent."
    ),
    "network_layer_conflict": (
        "A conflicting ARP mapping does not prove successful "
        "interception or man-in-the-middle activity; legitimate causes "
        "include DHCP reassignment, VM migration, and failover."
    ),
}


class RiskScoringConfig:
    """Plain, explicit configuration object (not `DetectorConfig` -
    this layer scores findings, not individual detector runs, so
    reusing the per-detector config shape would be misleading). Every
    value below is a documented heuristic default, not an empirically
    validated boundary."""

    def __init__(
        self,
        supporting_evidence_increment: float = 8.0,
        supporting_evidence_cap: float = 24.0,
        correlation_bonus: float = 10.0,
        scope_increment: float = 5.0,
        scope_cap: float = 15.0,
        sustained_activity_threshold_seconds: float = 60.0,
        sustained_activity_bonus: float = 5.0,
        default_base_strength: float = DEFAULT_BASE_STRENGTH,
    ) -> None:
        self.supporting_evidence_increment = supporting_evidence_increment
        self.supporting_evidence_cap = supporting_evidence_cap
        self.correlation_bonus = correlation_bonus
        self.scope_increment = scope_increment
        self.scope_cap = scope_cap
        self.sustained_activity_threshold_seconds = sustained_activity_threshold_seconds
        self.sustained_activity_bonus = sustained_activity_bonus
        self.default_base_strength = default_base_strength


# Severity boundaries: score >= threshold maps to that tier, checked
# highest-first. A plain heuristic split of the 0-100 scale into 5
# intuitive prioritization tiers - not empirically validated against
# real incident outcomes. Defined in exactly ONE place; nothing else
# in the codebase hardcodes a severity threshold.
_SEVERITY_BOUNDARIES: list[tuple[int, Severity]] = [
    (80, Severity.CRITICAL),
    (60, Severity.HIGH),
    (40, Severity.MEDIUM),
    (20, Severity.LOW),
    (0, Severity.INFO),
]


def score_to_severity(score: int) -> Severity:
    """Map a clamped 0-100 risk_score to a Severity tier. The single
    canonical mapping - never duplicated or re-implemented elsewhere."""
    for threshold, severity in _SEVERITY_BOUNDARIES:
        if score >= threshold:
            return severity
    return Severity.INFO  # unreachable given the 0 boundary above, kept for safety


def compute_base_strength(detector_ids: list[str], config: RiskScoringConfig) -> tuple[float, str, str]:
    """
    Returns `(base_strength, dominant_detector_id, category)` - the
    MAXIMUM base strength among the distinct `detector_ids` (never a
    sum - see module docstring on double-counting), and which detector
    achieved it (deterministic tie-break: `detector_ids` must already
    be sorted; the alphabetically-first maximum wins - `max()` returns
    the first occurrence among ties when iterating a sorted sequence).
    An unrecognized detector_id contributes `config.default_base_strength`
    and category "unknown" - never a fabricated/guessed category.
    """
    if not detector_ids:
        return (0.0, "", DEFAULT_CATEGORY)
    ordered = sorted(detector_ids)
    dominant = max(ordered, key=lambda d: DETECTOR_METADATA.get(d, (config.default_base_strength, DEFAULT_CATEGORY))[0])
    strength, category = DETECTOR_METADATA.get(dominant, (config.default_base_strength, DEFAULT_CATEGORY))
    return (strength, dominant, category)


def compute_supporting_bonus(distinct_detector_count: int, config: RiskScoringConfig) -> float:
    """Bonus for each ADDITIONAL distinct detector beyond the first
    (the first is already reflected in base_strength), capped so
    corroborating evidence has bounded, diminishing influence."""
    additional = max(0, distinct_detector_count - 1)
    return min(config.supporting_evidence_increment * additional, config.supporting_evidence_cap)


def compute_correlation_bonus(is_correlated: bool, config: RiskScoringConfig) -> float:
    """A flat bonus only for a GENUINE multi-detection correlation
    (established by the correlation layer's own rules - shared
    evidence or same-host temporal proximity), never for a singleton
    finding wrapping one uncorrelated detection."""
    return config.correlation_bonus if is_correlated else 0.0


def compute_scope_bonus(unique_host_count: int, config: RiskScoringConfig) -> float:
    """Bonus for breadth - each ADDITIONAL distinct host beyond the
    first involved in the finding's evidence, capped."""
    additional = max(0, unique_host_count - 1)
    return min(config.scope_increment * additional, config.scope_cap)


def compute_sustained_bonus(
    observed_at_range: tuple[Optional[float], Optional[float]], config: RiskScoringConfig
) -> float:
    """A flat bonus if the finding's observed activity span meets a
    minimum duration - a heuristic proxy for "sustained" rather than
    "momentary" behavior. 0.0 (never fabricated) if either endpoint of
    `observed_at_range` is missing."""
    start, end = observed_at_range
    if start is None or end is None:
        return 0.0
    if (end - start) >= config.sustained_activity_threshold_seconds:
        return config.sustained_activity_bonus
    return 0.0


def clamp_score(raw_total: float) -> int:
    """Clamp to the canonical [0, 100] integer range. Rounds to the
    nearest integer before clamping so a raw total of e.g. 99.6 reads
    as 100, not 99."""
    return int(max(0.0, min(100.0, round(raw_total))))


def compute_evidence_confidence(
    is_correlated: bool, correlation_rules: set[str], base_strength: float
) -> EvidenceConfidence:
    """
    Deterministic evidence-confidence tier - NEVER a probability, and
    never HIGH merely because many detections exist:

    - Not correlated (a singleton finding): LOW if the sole detector's
      base_strength is itself low (< 40, i.e. a detector already
      designed to be a weak signal - see DETECTOR_METADATA), otherwise
      MEDIUM. Never HIGH for a single, uncorroborated detection.
    - Correlated via DIRECT evidence overlap (`shared_flow_evidence`
      or `shared_packet_evidence` - the two detections reference the
      exact same flow/packet, not merely "same host, similar time"):
      HIGH.
    - Correlated only via `same_source_temporal_proximity` (weaker,
      circumstantial linkage - same host, nearby time, but no shared
      concrete evidence): MEDIUM.
    """
    if not is_correlated:
        return EvidenceConfidence.LOW if base_strength < 40 else EvidenceConfidence.MEDIUM
    if "shared_flow_evidence" in correlation_rules or "shared_packet_evidence" in correlation_rules:
        return EvidenceConfidence.HIGH
    return EvidenceConfidence.MEDIUM
