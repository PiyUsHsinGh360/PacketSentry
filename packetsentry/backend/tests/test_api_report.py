"""
Tests for POST /api/v1/analyze/report (Stage 15).

Follows the same TestClient convention as test_api_analyze.py, and
reuses the same conftest.py fixtures - this endpoint is expected to
behave identically to /api/v1/analyze for every error case, since both
share `_analyze_uploaded_file()`.
"""
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def _upload_report(path: Path, filename: str | None = None):
    with open(path, "rb") as handle:
        return client.post(
            "/api/v1/analyze/report",
            files={"file": (filename or path.name, handle, "application/octet-stream")},
        )


def test_report_route_exists():
    response = client.post("/api/v1/analyze/report")
    assert response.status_code != 404


def test_valid_upload_returns_html_report(multi_packet_pcap_path: Path):
    response = _upload_report(multi_packet_pcap_path)
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "<!DOCTYPE html>" in response.text
    assert multi_packet_pcap_path.name in response.text


def test_missing_file_returns_422():
    response = client.post("/api/v1/analyze/report")
    assert response.status_code == 422


def test_corrupted_capture_returns_422_same_as_json_endpoint(corrupted_capture_path: Path):
    response = _upload_report(corrupted_capture_path)
    assert response.status_code == 422
    # Error responses are still JSON (HTTPException), even from this route.
    assert response.json()["detail"]["code"] == "CORRUPTED_CAPTURE"


def test_invalid_file_masquerading_as_pcap_returns_415(
    invalid_file_masquerading_as_pcap_path: Path,
):
    response = _upload_report(invalid_file_masquerading_as_pcap_path)
    assert response.status_code == 415


def test_unexpected_exception_returns_500_without_leaking_details(
    multi_packet_pcap_path: Path, monkeypatch: pytest.MonkeyPatch
):
    def _boom(*args, **kwargs):
        raise RuntimeError("a very specific internal secret detail")

    monkeypatch.setattr("app.api.routes_analyze.analyze", _boom)

    response = _upload_report(multi_packet_pcap_path)
    assert response.status_code == 500
    assert "RuntimeError" not in response.text
    assert "a very specific internal secret detail" not in response.text


def _count_leftover_uploads() -> int:
    tmp_dir = Path(tempfile.gettempdir())
    return len(list(tmp_dir.glob("packetsentry_upload_*")))


def test_temp_file_cleaned_up_after_report_success(multi_packet_pcap_path: Path):
    before = _count_leftover_uploads()
    _upload_report(multi_packet_pcap_path)
    assert _count_leftover_uploads() == before


def test_temp_file_cleaned_up_after_report_error(corrupted_capture_path: Path):
    before = _count_leftover_uploads()
    _upload_report(corrupted_capture_path)
    assert _count_leftover_uploads() == before


def test_report_response_never_contains_server_temp_path(multi_packet_pcap_path: Path):
    response = _upload_report(multi_packet_pcap_path)
    assert tempfile.gettempdir() not in response.text
    assert "packetsentry_upload_" not in response.text


def test_json_analyze_endpoint_unaffected_by_report_endpoint(multi_packet_pcap_path: Path):
    """Regression guard for the routes_analyze.py refactor: the
    original JSON endpoint's contract must be byte-for-byte unchanged."""
    with open(multi_packet_pcap_path, "rb") as handle:
        response = client.post(
            "/api/v1/analyze",
            files={"file": (multi_packet_pcap_path.name, handle, "application/octet-stream")},
        )
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {
        "status",
        "filename",
        "capture_format",
        "statistics",
        "findings",
        "detector_errors",
    }
