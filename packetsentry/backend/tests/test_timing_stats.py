"""Tests for app.features.timing_stats (Stage 9's generic timing helpers)."""
import math

from app.features.timing_stats import coefficient_of_variation, compute_interval_statistics


# --- coefficient_of_variation ---


def test_cv_none_for_empty_list():
    assert coefficient_of_variation([]) is None


def test_cv_none_for_single_value():
    assert coefficient_of_variation([5.0]) is None


def test_cv_none_when_mean_is_zero():
    assert coefficient_of_variation([-1.0, 1.0]) is None


def test_cv_zero_for_identical_values():
    assert coefficient_of_variation([10.0, 10.0, 10.0]) == 0.0


def test_cv_is_deterministic():
    values = [10.0, 12.0, 9.0, 11.0, 10.5]
    assert coefficient_of_variation(values) == coefficient_of_variation(values)


def test_cv_higher_for_more_spread_values():
    tight = coefficient_of_variation([59.0, 60.0, 61.0, 60.0])
    spread = coefficient_of_variation([10.0, 60.0, 110.0, 60.0])
    assert spread > tight


# --- compute_interval_statistics ---


def test_empty_timestamps_returns_zero_count_and_none_stats():
    stats = compute_interval_statistics([])
    assert stats.interval_count == 0
    assert stats.mean_seconds is None
    assert stats.median_seconds is None
    assert stats.stddev_seconds is None
    assert stats.min_seconds is None
    assert stats.max_seconds is None
    assert stats.coefficient_of_variation is None


def test_single_timestamp_returns_zero_count():
    stats = compute_interval_statistics([100.0])
    assert stats.interval_count == 0
    assert stats.mean_seconds is None


def test_two_timestamps_produce_one_interval_no_stddev():
    stats = compute_interval_statistics([100.0, 160.0])
    assert stats.interval_count == 1
    assert stats.mean_seconds == 60.0
    assert stats.median_seconds == 60.0
    assert stats.min_seconds == 60.0
    assert stats.max_seconds == 60.0
    # stdev of a single value is mathematically undefined
    assert stats.stddev_seconds is None
    assert stats.coefficient_of_variation is None


def test_identical_timestamps_produce_zero_intervals():
    stats = compute_interval_statistics([100.0, 100.0, 100.0])
    assert stats.interval_count == 2
    assert stats.mean_seconds == 0.0
    assert stats.max_seconds == 0.0
    # CV undefined when mean is 0 (would divide by zero)
    assert stats.coefficient_of_variation is None


def test_regular_intervals_have_zero_cv():
    stats = compute_interval_statistics([0.0, 60.0, 120.0, 180.0, 240.0])
    assert stats.interval_count == 4
    assert stats.mean_seconds == 60.0
    assert stats.median_seconds == 60.0
    assert stats.stddev_seconds == 0.0
    assert stats.coefficient_of_variation == 0.0


def test_input_order_does_not_matter():
    ordered = compute_interval_statistics([0.0, 60.0, 120.0, 180.0])
    shuffled = compute_interval_statistics([180.0, 0.0, 120.0, 60.0])
    assert ordered == shuffled


def test_non_monotonic_input_is_sorted_before_computing_intervals():
    # timestamps arrive out of order but represent the same underlying
    # event sequence once sorted
    stats = compute_interval_statistics([50.0, 10.0, 30.0])
    assert stats.interval_count == 2
    assert stats.min_seconds == 20.0
    assert stats.max_seconds == 20.0


def test_irregular_intervals_have_nonzero_cv():
    stats = compute_interval_statistics([0.0, 5.0, 400.0, 410.0])
    assert stats.coefficient_of_variation is not None
    assert stats.coefficient_of_variation > 0.5


def test_result_is_deterministic():
    timestamps = [0.0, 61.0, 119.0, 182.0, 238.0]
    assert compute_interval_statistics(timestamps) == compute_interval_statistics(timestamps)


def test_does_not_duplicate_flow_features_semantics_but_is_reusable():
    # Sanity check that this module's stats, applied to the SAME kind
    # of sequence FlowFeatures.inter_arrival_* already summarizes
    # within one flow (packet timestamps), agree with the same
    # underlying math - confirming this is a generic reimplementation
    # of the same concept, not a divergent one, just applicable to any
    # timestamp sequence (e.g. between-flow connection times).
    packet_timestamps = [1000.0, 1001.5, 1003.0, 1004.2]
    stats = compute_interval_statistics(packet_timestamps)
    expected_mean = (1.5 + 1.5 + 1.2) / 3
    assert math.isclose(stats.mean_seconds, expected_mean)
