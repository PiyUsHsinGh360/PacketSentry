"""
Evidence Correlator (Stage 11).

`correlate()` is the single entry point: takes every `RawDetection`
from one `DetectionEngine.run()` call and groups them into
`CorrelatedFinding`s using two deterministic, explainable rules - never
machine learning, never a black-box score, never randomness or
wall-clock time:

1. **shared_flow_evidence** / **shared_packet_evidence** - two
   detections that reference at least one of the same
   `affected_flow_keys` or `evidence_packet_indices` are always
   correlated. This is direct, unambiguous, empirical evidence overlap
   - no threshold or configuration needed.
2. **same_source_temporal_proximity** - two detections sharing the
   same primary host (`affected_hosts[0]`) are correlated only if both
   have an `observed_at` and the two fall within
   `CorrelationConfig.temporal_correlation_window_seconds` of each
   other. Same host ALONE, with no time bound, would over-correlate
   two unrelated behaviors from opposite ends of a long capture into
   one artificial finding - see docs/DECISION_LOG.md.

Grouping is transitive (standard connected-components over a graph
where nodes are detections and edges are the relationships above): if
A correlates with B and B correlates with C, all three land in one
finding, even if A and C alone would not have matched a rule directly.
This is the natural, honest reading of "these observations are all
related to each other", not scope creep - it only ever merges through
an already-established explainable edge.

Every input detection appears in exactly one output finding - either
as part of a genuine multi-detection correlation, or alone in a
singleton finding (explicitly marked `is_correlated=False`) if nothing
else matched. Deliberately NOT implemented: "same source host" as a
correlation trigger on its own (no time bound), and "overlapping
destination context" (flagged in the Stage 11 brief as needing careful
handling) - both excluded to keep the model conservative; see
docs/DECISION_LOG.md for the full reasoning.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Optional

from app.correlation.correlation_model import CorrelatedFinding, CorrelationConfig, CorrelationReason
from app.detection.detector_base import RawDetection


class _UnionFind:
    """Minimal, dependency-free union-find for connected-components
    grouping - no third-party graph library needed for this size of
    problem (detections per capture, not packets or flows)."""

    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, x: int) -> int:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            self._parent[root_a] = root_b


def _detection_sort_key(detection: RawDetection):
    """Deterministic ordering key so output never depends on the
    order detections happened to arrive in - detections with no
    observed_at sort last, never fabricated as 0.0."""
    has_time = detection.observed_at is not None
    return (
        0 if has_time else 1,
        detection.observed_at if has_time else 0.0,
        detection.detector_id,
        tuple(sorted(detection.affected_flow_keys)),
    )


def _evaluate_relationship(
    a: RawDetection, b: RawDetection, config: CorrelationConfig
) -> Optional[CorrelationReason]:
    """At most one reason per pair - the first matching rule, checked
    in the priority order documented in the module docstring (direct
    evidence overlap before the weaker temporal-proximity rule)."""
    shared_flows = set(a.affected_flow_keys) & set(b.affected_flow_keys)
    if shared_flows:
        return CorrelationReason(
            rule="shared_flow_evidence",
            detail=f"Shared flow key(s): {', '.join(sorted(shared_flows))}",
        )

    shared_packets = set(a.evidence_packet_indices) & set(b.evidence_packet_indices)
    if shared_packets:
        return CorrelationReason(
            rule="shared_packet_evidence",
            detail=f"Shared packet index/indices: {', '.join(str(p) for p in sorted(shared_packets))}",
        )

    if a.affected_hosts and b.affected_hosts and a.affected_hosts[0] == b.affected_hosts[0]:
        if a.observed_at is not None and b.observed_at is not None:
            gap = abs(a.observed_at - b.observed_at)
            if gap <= config.temporal_correlation_window_seconds:
                return CorrelationReason(
                    rule="same_source_temporal_proximity",
                    detail=(
                        f"Same source host '{a.affected_hosts[0]}', {gap:.1f}s apart "
                        f"(within the {config.temporal_correlation_window_seconds:.0f}s "
                        f"correlation window)"
                    ),
                )

    return None


def _build_explanation(members: list[RawDetection], reasons: list[CorrelationReason], primary_host: Optional[str]) -> str:
    if len(members) == 1:
        host_text = f" for host {members[0].affected_hosts[0]}" if members[0].affected_hosts else ""
        return (
            f"Uncorrelated detection: {members[0].detector_id}{host_text}. No "
            f"other detection in this run shared flow evidence, packet "
            f"evidence, or occurred at the same source host within the "
            f"correlation window."
        )

    detector_ids = sorted({m.detector_id for m in members})
    rules = sorted({r.rule for r in reasons})
    host_text = f" associated with host {primary_host}" if primary_host else ""
    return (
        f"{len(members)} related detections{host_text} ({', '.join(detector_ids)}), "
        f"correlated via: {', '.join(rules)}. This indicates multiple "
        f"independent detection signals are related to the same evidence "
        f"or source - it does NOT confirm a coordinated attack, attacker "
        f"identity, or compromise. Review each underlying detection's own "
        f"explanation and evidence individually."
    )


def _build_finding(
    finding_id: str, members: list[RawDetection], reasons: list[CorrelationReason]
) -> CorrelatedFinding:
    detector_ids = sorted({m.detector_id for m in members})
    hosts = {m.affected_hosts[0] for m in members if m.affected_hosts}
    primary_host = next(iter(hosts)) if len(hosts) == 1 else None

    observed_ats = [m.observed_at for m in members if m.observed_at is not None]
    observed_range = (min(observed_ats), max(observed_ats)) if observed_ats else (None, None)

    # Deduplicate reasons by (rule, detail) while keeping deterministic order.
    deduped_reasons = sorted({(r.rule, r.detail) for r in reasons})
    unique_reasons = [CorrelationReason(rule=rule, detail=detail) for rule, detail in deduped_reasons]

    return CorrelatedFinding(
        finding_id=finding_id,
        detections=members,
        correlation_reasons=unique_reasons,
        detector_ids=detector_ids,
        primary_host=primary_host,
        observed_at_range=observed_range,
        explanation=_build_explanation(members, unique_reasons, primary_host),
    )


def _finding_sort_key(finding: CorrelatedFinding):
    start, _ = finding.observed_at_range
    has_time = start is not None
    return (
        0 if has_time else 1,
        start if has_time else 0.0,
        tuple(finding.detector_ids),
        -len(finding.detections),
    )


def correlate(
    detections: list[RawDetection], config: Optional[CorrelationConfig] = None
) -> list[CorrelatedFinding]:
    """
    Group `detections` into `CorrelatedFinding`s. Deterministic: the
    same input list (regardless of its original order) and the same
    config always produce identical output, including finding IDs.
    """
    config = config or CorrelationConfig()
    if not detections:
        return []

    ordered = sorted(detections, key=_detection_sort_key)
    n = len(ordered)

    union_find = _UnionFind(n)
    pair_reasons: dict[tuple[int, int], CorrelationReason] = {}
    for i in range(n):
        for j in range(i + 1, n):
            reason = _evaluate_relationship(ordered[i], ordered[j], config)
            if reason is not None:
                union_find.union(i, j)
                pair_reasons[(i, j)] = reason

    components: dict[int, list[int]] = defaultdict(list)
    for index in range(n):
        components[union_find.find(index)].append(index)

    findings: list[CorrelatedFinding] = []
    for member_indices in components.values():
        member_indices.sort()
        members = [ordered[i] for i in member_indices]
        index_set = set(member_indices)
        component_reasons = [
            reason for (i, j), reason in pair_reasons.items() if i in index_set and j in index_set
        ]
        findings.append(_build_finding("pending", members, component_reasons))

    findings.sort(key=_finding_sort_key)

    # Assign final, sequential, deterministic IDs only after the final
    # sort - avoids any dependency on dict/component iteration order.
    finalized: list[CorrelatedFinding] = []
    for position, finding in enumerate(findings, start=1):
        finalized.append(finding.model_copy(update={"finding_id": f"finding-{position:04d}"}))
    return finalized
