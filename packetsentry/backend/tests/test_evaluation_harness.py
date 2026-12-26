"""
Tests for the Stage 16 evaluation harness (`app/evaluation/`).

Split into two groups: metric-computation correctness against small
synthetic registries/corpora the test controls directly (so edge
cases like zero-division are exercised deliberately), and an
integration check that the REAL default registry + REAL built-in
corpus produces a well-formed, fully-passing report - this doubles as
a regression guard for detector threshold behavior (see
docs/DECISION_LOG.md ADR-027).
"""
from app.analysis.analyzer import build_default_registry
from app.detection.detector_base import (
    Detector,
    DetectorConfig,
    DetectorMetadata,
    FeatureSet,
    RawDetection,
)
from app.detection.registry import DetectorRegistry
from app.evaluation.evaluation_model import LabeledCase
from app.evaluation.evaluator import evaluate_detectors
from app.evaluation.labeled_cases import build_default_corpus


class _AlwaysFiresDetector(Detector):
    """Test double: fires exactly one RawDetection for every case, regardless of input."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="always_fires",
            display_name="Always Fires (test double)",
            category="test",
            description="Fires unconditionally - used only to exercise evaluator edge cases.",
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        return [RawDetection(detector_id="always_fires", explanation="test double always fires")]


class _NeverFiresDetector(Detector):
    """Test double: never fires, regardless of input."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="never_fires",
            display_name="Never Fires (test double)",
            category="test",
            description="Never fires - used only to exercise evaluator edge cases.",
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        return []


def _empty_case(name: str, expected: frozenset[str] = frozenset()) -> LabeledCase:
    return LabeledCase(
        name=name,
        description="Synthetic case for evaluator unit tests.",
        feature_set=FeatureSet(),
        expected_positive_detector_ids=expected,
    )


# --- metric computation correctness ---


def test_perfect_detector_scores_precision_recall_f1_of_one():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    cases = [_empty_case("c1", frozenset({"always_fires"}))]

    report = evaluate_detectors(cases, registry)

    metrics = next(m for m in report.detector_metrics if m.detector_id == "always_fires")
    assert metrics.true_positives == 1
    assert metrics.false_positives == 0
    assert metrics.false_negatives == 0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1 == 1.0


def test_detector_that_never_fires_but_was_expected_has_zero_recall():
    registry = DetectorRegistry()
    registry.register(_NeverFiresDetector())
    cases = [_empty_case("c1", frozenset({"never_fires"}))]

    report = evaluate_detectors(cases, registry)

    metrics = next(m for m in report.detector_metrics if m.detector_id == "never_fires")
    assert metrics.true_positives == 0
    assert metrics.false_negatives == 1
    assert metrics.recall == 0.0
    # precision has an undefined denominator here (tp + fp == 0) -
    # must be None, never a fabricated 0.0 or 1.0.
    assert metrics.precision is None
    assert metrics.f1 is None


def test_detector_that_fires_unexpectedly_has_zero_precision():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    cases = [_empty_case("c1", frozenset())]  # not expected to fire

    report = evaluate_detectors(cases, registry)

    metrics = next(m for m in report.detector_metrics if m.detector_id == "always_fires")
    assert metrics.false_positives == 1
    assert metrics.true_positives == 0
    assert metrics.precision == 0.0
    # recall has an undefined denominator here (tp + fn == 0).
    assert metrics.recall is None


def test_detector_with_no_relevant_cases_has_all_none_metrics():
    """A detector that is never expected to fire AND never actually
    fires across the whole corpus has an undefined precision/recall,
    not a fabricated 0.0 or 1.0 - it was simply never exercised."""
    registry = DetectorRegistry()
    registry.register(_NeverFiresDetector())
    cases = [_empty_case("c1", frozenset())]

    report = evaluate_detectors(cases, registry)

    metrics = next(m for m in report.detector_metrics if m.detector_id == "never_fires")
    assert metrics.true_negatives == 1
    assert metrics.precision is None
    assert metrics.recall is None
    assert metrics.f1 is None


def test_every_registered_detector_appears_exactly_once():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    registry.register(_NeverFiresDetector())
    cases = [_empty_case("c1")]

    report = evaluate_detectors(cases, registry)

    detector_ids = [m.detector_id for m in report.detector_metrics]
    assert sorted(detector_ids) == ["always_fires", "never_fires"]
    assert len(detector_ids) == len(set(detector_ids))


def test_case_count_matches_input():
    registry = DetectorRegistry()
    registry.register(_NeverFiresDetector())
    cases = [_empty_case("c1"), _empty_case("c2"), _empty_case("c3")]

    report = evaluate_detectors(cases, registry)

    assert report.case_count == 3


def test_empty_corpus_yields_all_none_metrics_not_a_crash():
    registry = DetectorRegistry()
    registry.register(_NeverFiresDetector())

    report = evaluate_detectors([], registry)

    assert report.case_count == 0
    metrics = report.detector_metrics[0]
    assert metrics.true_positives == 0
    assert metrics.precision is None
    assert metrics.recall is None


def test_evaluator_is_deterministic_for_the_same_input():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    registry.register(_NeverFiresDetector())
    cases = [_empty_case("c1", frozenset({"always_fires"})), _empty_case("c2")]

    first = evaluate_detectors(cases, registry)
    second = evaluate_detectors(cases, registry)

    assert first.model_dump() == second.model_dump()


# --- integration: real registry + real built-in corpus ---


def test_default_corpus_covers_every_registered_detector_with_a_positive_case():
    corpus = build_default_corpus()
    all_expected = set()
    for case in corpus:
        all_expected |= case.expected_positive_detector_ids

    registry = build_default_registry()
    registered_ids = {d.metadata.detector_id for d in registry.list_detectors()}

    assert all_expected == registered_ids


def test_default_corpus_includes_at_least_one_negative_case_per_detector():
    """Every detector must have at least one case where it is NOT
    expected to fire - otherwise precision is meaningless (never
    exercised on a true negative)."""
    corpus = build_default_corpus()
    registry = build_default_registry()
    registered_ids = {d.metadata.detector_id for d in registry.list_detectors()}

    for detector_id in registered_ids:
        assert any(
            detector_id not in case.expected_positive_detector_ids for case in corpus
        ), detector_id


def test_real_registry_against_default_corpus_produces_full_report():
    registry = build_default_registry()
    corpus = build_default_corpus()

    report = evaluate_detectors(corpus, registry)

    assert report.case_count == len(corpus)
    detector_ids = {m.detector_id for m in report.detector_metrics}
    assert detector_ids == {d.metadata.detector_id for d in registry.list_detectors()}


def test_every_detector_achieves_perfect_precision_and_recall_on_its_own_corpus():
    """This is the harness's own sanity check on its built-in corpus,
    not a general validation of detector correctness against
    real-world traffic (explicitly out of scope - see
    docs/DECISION_LOG.md ADR-027). If a future change to any
    detector's default threshold regresses this, it is a signal worth
    investigating, not a hard architectural guarantee."""
    registry = build_default_registry()
    corpus = build_default_corpus()

    report = evaluate_detectors(corpus, registry)

    for metrics in report.detector_metrics:
        assert metrics.precision == 1.0, f"{metrics.detector_id}: precision={metrics.precision}"
        assert metrics.recall == 1.0, f"{metrics.detector_id}: recall={metrics.recall}"


def test_real_evaluation_never_touches_the_network():
    import app.evaluation.evaluator as evaluator_module
    import app.evaluation.labeled_cases as labeled_cases_module

    for module in (evaluator_module, labeled_cases_module):
        source = open(module.__file__).read()
        for forbidden in ("requests.", "urllib", "http.client", "socket.", "virustotal", "abuseipdb"):
            assert forbidden not in source.lower(), (module.__name__, forbidden)


def test_evaluation_report_never_modifies_detector_state():
    """Running the harness twice against the same registry must not
    change its behavior - the harness only reads/measures, it never
    reconfigures a detector."""
    registry = build_default_registry()
    corpus = build_default_corpus()

    first = evaluate_detectors(corpus, registry)
    second = evaluate_detectors(corpus, registry)

    assert first.model_dump() == second.model_dump()
