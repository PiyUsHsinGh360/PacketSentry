"""
Generic timing/interval statistics helpers (Stage 9).

Pure, deterministic functions operating on plain numeric sequences -
not specific to beaconing or any one detector. `FlowFeatures` already
carries inter-arrival statistics computed WITHIN one flow (between
packets of that flow - see `FlowFeatures.inter_arrival_*`, Stage 5).
This module computes the same kind of statistics generically, over ANY
timestamp sequence, so the math can also be applied BETWEEN separate
flows/connections (e.g. "when did each connection to this destination
start") without a detector duplicating it - reusable by any future
detector or feature that needs to reason about event regularity
(connection timing, retry timing, polling timing, etc).

Living in `app.features` (not inside a detector) keeps this a reusable
measurement, not detector-only logic - see docs/DECISION_LOG.md.
"""
from __future__ import annotations

import statistics
from typing import NamedTuple, Optional


def coefficient_of_variation(values: list[float]) -> Optional[float]:
    """
    Coefficient of variation (CV = stddev / mean) for a list of
    numeric values - a scale-free measure of relative spread. Lower
    values indicate the numbers cluster more tightly around their
    mean; higher values indicate more relative spread.

    Returns None (never a fabricated 0.0 or infinity) when fewer than
    2 values are given (sample standard deviation is undefined for a
    single value) or when the mean is exactly 0.0 (would require
    dividing by zero).

    Limitation: CV alone says nothing about WHY a set of values is
    consistent - regular automated processes and coincidental
    regularity can both produce a low CV. It is one statistic among
    several a caller should combine with observation count, duration,
    and other context - never sufficient evidence on its own.
    """
    if len(values) < 2:
        return None
    mean = statistics.mean(values)
    if mean == 0:
        return None
    return statistics.stdev(values) / mean


class IntervalStatistics(NamedTuple):
    """Inter-arrival interval statistics derived from a sequence of
    event timestamps. `interval_count` is `len(timestamps) - 1` once
    timestamps are deduplicated-by-position (i.e. one interval per
    consecutive pair) - 0 when fewer than 2 timestamps were given, in
    which case every other field is None (never a fabricated 0.0)."""

    interval_count: int
    mean_seconds: Optional[float]
    median_seconds: Optional[float]
    stddev_seconds: Optional[float]
    min_seconds: Optional[float]
    max_seconds: Optional[float]
    coefficient_of_variation: Optional[float]


_EMPTY_INTERVAL_STATISTICS = IntervalStatistics(0, None, None, None, None, None, None)


def compute_interval_statistics(timestamps: list[float]) -> IntervalStatistics:
    """
    Compute inter-arrival interval statistics from a list of event
    timestamps (seconds). Input order does not matter - timestamps are
    sorted internally first. Returns an all-None/zero-count
    `IntervalStatistics` if fewer than 2 timestamps are given (no
    interval can be computed).
    """
    ordered = sorted(timestamps)
    if len(ordered) < 2:
        return _EMPTY_INTERVAL_STATISTICS
    intervals = [b - a for a, b in zip(ordered, ordered[1:])]
    return IntervalStatistics(
        interval_count=len(intervals),
        mean_seconds=statistics.mean(intervals),
        median_seconds=statistics.median(intervals),
        stddev_seconds=statistics.stdev(intervals) if len(intervals) >= 2 else None,
        min_seconds=min(intervals),
        max_seconds=max(intervals),
        coefficient_of_variation=coefficient_of_variation(intervals),
    )
