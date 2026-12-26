"""
Tests for GET /api/v1/evaluation (Stage 26).

Follows the same `TestClient` convention as `test_api_analyze.py` /
`test_health.py`. Verifies the HTTP adapter wraps the existing,
already-tested evaluation harness (`test_evaluation_harness.py`)
correctly - it does not re-verify precision/recall/F1 arithmetic
itself, which is the harness's own responsibility.
"""
from fastapi.testclient import TestClient

from app.analysis.analyzer import build_default_registry
from app.evaluation.evaluator import evaluate_detectors
from app.evaluation.labeled_cases import build_default_corpus
from app.main import app

client = TestClient(app)


def test_evaluation_route_exists_and_is_read_only():
    get_response = client.get("/api/v1/evaluation")
    assert get_response.status_code == 200

    # No mutating method is supported for this endpoint - it is a
    # pure, read-only visibility surface (Stage 26 scope).
    for method in (client.post, client.put, client.patch, client.delete):
        response = method("/api/v1/evaluation")
        assert response.status_code in (404, 405)


def test_response_matches_direct_harness_call():
    """The HTTP response must match calling the harness directly with
    the same default registry/corpus - the route must not diverge
    from, duplicate, or reinterpret the harness's own output."""
    expected = evaluate_detectors(build_default_corpus(), build_default_registry())

    response = client.get("/api/v1/evaluation")
    assert response.status_code == 200
    body = response.json()

    assert body["case_count"] == expected.case_count
    assert len(body["detector_metrics"]) == len(expected.detector_metrics)

    expected_by_id = {m.detector_id: m for m in expected.detector_metrics}
    for metric in body["detector_metrics"]:
        exp = expected_by_id[metric["detector_id"]]
        assert metric["true_positives"] == exp.true_positives
        assert metric["false_positives"] == exp.false_positives
        assert metric["false_negatives"] == exp.false_negatives
        assert metric["true_negatives"] == exp.true_negatives
        assert metric["precision"] == exp.precision
        assert metric["recall"] == exp.recall
        assert metric["f1"] == exp.f1


def test_case_count_matches_built_in_corpus_size():
    response = client.get("/api/v1/evaluation")
    assert response.status_code == 200
    assert response.json()["case_count"] == len(build_default_corpus())


def test_every_registered_detector_appears_exactly_once():
    response = client.get("/api/v1/evaluation")
    body = response.json()

    registry = build_default_registry()
    expected_ids = sorted(d.metadata.detector_id for d in registry.list_detectors())
    returned_ids = sorted(m["detector_id"] for m in body["detector_metrics"])

    assert returned_ids == expected_ids
    assert len(returned_ids) == len(set(returned_ids))


def test_undefined_metrics_are_null_not_zero():
    """A detector with a zero denominator for a metric must serialize
    that metric as JSON `null`, never a fabricated `0.0` - mirrors
    `evaluation_model.py`'s own documented contract."""
    response = client.get("/api/v1/evaluation")
    body = response.json()

    for metric in body["detector_metrics"]:
        if metric["true_positives"] + metric["false_positives"] == 0:
            assert metric["precision"] is None
        if metric["true_positives"] + metric["false_negatives"] == 0:
            assert metric["recall"] is None


def test_response_never_leaks_filesystem_paths_or_raw_exceptions():
    response = client.get("/api/v1/evaluation")
    body = response.json()
    raw = str(body)
    assert "/tmp" not in raw
    assert "Traceback" not in raw
    assert "packetsentry_upload_" not in raw


def test_health_endpoint_still_works():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_analyze_endpoint_still_registered():
    response = client.post("/api/v1/analyze")
    assert response.status_code != 404
