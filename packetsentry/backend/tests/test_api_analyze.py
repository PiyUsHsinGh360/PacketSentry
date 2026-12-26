"""
Tests for POST /api/v1/analyze (Stage 14).

Follows the same TestClient convention as test_health.py. Every
capture file used is one of the shared conftest.py fixtures (Scapy-
generated at test time) - no binary fixture files, no network access.
"""
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.analysis.analysis_model import AnalysisStatus
from app.main import app

client = TestClient(app)


def _upload(path: Path, filename: str | None = None):
    with open(path, "rb") as handle:
        return client.post(
            "/api/v1/analyze",
            files={"file": (filename or path.name, handle, "application/octet-stream")},
        )


# --- health regression ---


def test_health_endpoint_still_works():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


# --- route existence / happy path ---


def test_analyze_route_exists():
    # No file supplied - FastAPI's own File(...) validation should
    # reject this with 422, not 404. A 404 would mean the route isn't
    # registered at all.
    response = client.post("/api/v1/analyze")
    assert response.status_code != 404


def test_valid_upload_returns_success(multi_packet_pcap_path: Path):
    response = _upload(multi_packet_pcap_path)
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == AnalysisStatus.SUCCESS.value


def test_valid_upload_response_schema_fields(multi_packet_pcap_path: Path):
    response = _upload(multi_packet_pcap_path)
    body = response.json()
    for field in ("status", "filename", "capture_format", "statistics", "findings", "detector_errors"):
        assert field in body
    assert body["filename"] == multi_packet_pcap_path.name
    assert body["capture_format"] == "PCAP"
    assert body["statistics"]["total_packets_read"] == 5


def test_valid_pcapng_upload_reports_correct_format(valid_pcapng_path: Path):
    response = _upload(valid_pcapng_path)
    assert response.status_code == 200
    assert response.json()["capture_format"] == "PCAPNG"


# --- findings preserved, matches analyze() directly ---


def test_findings_and_statistics_match_direct_analyze_call(multi_packet_pcap_path: Path, tmp_path: Path):
    from app.analysis.analyzer import analyze

    # A byte-identical copy, so both the API and a direct analyze()
    # call process the exact same capture content.
    copy_path = tmp_path / "copy_for_direct_call.pcap"
    copy_path.write_bytes(multi_packet_pcap_path.read_bytes())

    direct_result = analyze(copy_path)
    response = _upload(multi_packet_pcap_path)
    body = response.json()

    assert body["statistics"] == direct_result.statistics.model_dump()
    assert len(body["findings"]) == len(direct_result.findings)
    assert [f["finding_id"] for f in body["findings"]] == [
        f.finding_id for f in direct_result.findings
    ]


# --- missing / invalid input handling ---


def test_missing_file_returns_422():
    response = client.post("/api/v1/analyze")
    assert response.status_code == 422


def test_invalid_file_masquerading_as_pcap_returns_415(
    invalid_file_masquerading_as_pcap_path: Path,
):
    response = _upload(invalid_file_masquerading_as_pcap_path)
    assert response.status_code == 415
    body = response.json()
    assert body["detail"]["code"] == "UNSUPPORTED_FORMAT"


def test_corrupted_capture_returns_422(corrupted_capture_path: Path):
    response = _upload(corrupted_capture_path)
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "CORRUPTED_CAPTURE"


def test_empty_capture_returns_422(empty_capture_pcap_path: Path):
    response = _upload(empty_capture_pcap_path)
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "EMPTY_CAPTURE"


def test_zero_byte_file_returns_422(zero_byte_file_path: Path):
    response = _upload(zero_byte_file_path)
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "EMPTY_CAPTURE"


# --- unexpected internal failure handling ---


def test_unexpected_analyze_exception_returns_500_without_leaking_details(
    multi_packet_pcap_path: Path, monkeypatch: pytest.MonkeyPatch
):
    def _boom(*args, **kwargs):
        raise RuntimeError("a very specific internal secret detail")

    monkeypatch.setattr("app.api.routes_analyze.analyze", _boom)

    response = _upload(multi_packet_pcap_path)
    assert response.status_code == 500
    body = response.json()
    assert body["detail"]["code"] == "INTERNAL_ERROR"
    assert "RuntimeError" not in response.text
    assert "a very specific internal secret detail" not in response.text
    assert "Traceback" not in response.text


# --- per-detector failure messages must not leak raw exception text ---
# (Stage 17 audit: `DetectionEngine.run()` isolates one detector's
# exception from the rest of the run and preserves the raw
# `str(exception)` for internal/developer visibility - see
# app/detection/engine.py. That text was never written with an HTTP
# client as its audience, unlike IngestionError messages, which are
# deliberately pre-sanitized at the source. Before this fix, a
# detector's raw exception string reached the client verbatim inside
# a 200 OK `detector_errors[].message` field.)


def test_detector_error_message_is_sanitized_not_raw_exception_text(
    multi_packet_pcap_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.analysis.analysis_model import AnalysisResult, InputMetadata
    from app.detection.engine import DetectorExecutionError

    def _fake_analyze(*args, **kwargs):
        return AnalysisResult(
            status=AnalysisStatus.SUCCESS,
            input=InputMetadata(path="irrelevant", capture_format="PCAP"),
            detector_errors=[
                DetectorExecutionError(
                    detector_id="port_scan",
                    error_type="RuntimeError",
                    message="a very specific internal secret detail",
                )
            ],
        )

    monkeypatch.setattr("app.api.routes_analyze.analyze", _fake_analyze)

    response = _upload(multi_packet_pcap_path)
    assert response.status_code == 200
    body = response.json()

    assert len(body["detector_errors"]) == 1
    error = body["detector_errors"][0]
    # Safe, non-sensitive fields still pass through unchanged.
    assert error["detector_id"] == "port_scan"
    assert error["error_type"] == "RuntimeError"
    # The raw exception message must never reach the client.
    assert "a very specific internal secret detail" not in response.text
    assert error["message"] != "a very specific internal secret detail"


# --- temporary file cleanup ---


def _count_leftover_uploads() -> int:
    tmp_dir = Path(tempfile.gettempdir())
    return len(list(tmp_dir.glob("packetsentry_upload_*")))


def test_temp_file_cleaned_up_after_success(multi_packet_pcap_path: Path):
    before = _count_leftover_uploads()
    _upload(multi_packet_pcap_path)
    assert _count_leftover_uploads() == before


def test_temp_file_cleaned_up_after_ingestion_error(corrupted_capture_path: Path):
    before = _count_leftover_uploads()
    _upload(corrupted_capture_path)
    assert _count_leftover_uploads() == before


def test_temp_file_cleaned_up_after_unexpected_exception(
    multi_packet_pcap_path: Path, monkeypatch: pytest.MonkeyPatch
):
    def _boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.api.routes_analyze.analyze", _boom)

    before = _count_leftover_uploads()
    _upload(multi_packet_pcap_path)
    assert _count_leftover_uploads() == before


# --- response never leaks the server's internal temp path ---


def test_response_never_contains_server_temp_path(multi_packet_pcap_path: Path):
    response = _upload(multi_packet_pcap_path)
    assert tempfile.gettempdir() not in response.text
    assert "packetsentry_upload_" not in response.text


def test_error_response_never_contains_server_temp_path(corrupted_capture_path: Path):
    response = _upload(corrupted_capture_path)
    assert tempfile.gettempdir() not in response.text
    assert "packetsentry_upload_" not in response.text


# --- determinism ---


def test_repeated_uploads_of_same_capture_are_deterministic(multi_packet_pcap_path: Path):
    first = _upload(multi_packet_pcap_path).json()
    second = _upload(multi_packet_pcap_path).json()
    assert first["findings"] == second["findings"]
    assert first["statistics"] == second["statistics"]


# --- architectural boundary: API never bypasses analyze() ---


def test_route_module_only_invokes_analyze_boundary_not_detectors():
    """Inspects actual import/call statements (via the `ast` module,
    not a raw substring search) so this test cannot be tripped up by
    the module's own prose docstrings mentioning these names."""
    import ast

    import app.api.routes_analyze as routes_module

    source = open(routes_module.__file__).read()
    tree = ast.parse(source)

    imported_names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                imported_names.add(f"{module}.{alias.name}")

    assert "app.analysis.analyzer.analyze" in imported_names

    forbidden_import_prefixes = (
        "app.detection.engine",
        "app.detection.detectors",
        "app.correlation",
        "app.findings",
    )
    for name in imported_names:
        for forbidden in forbidden_import_prefixes:
            assert not name.startswith(forbidden), name

    called_function_names = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    for forbidden_call in ("DetectionEngine", "correlate", "build_findings"):
        assert forbidden_call not in called_function_names


# --- offline-first: no network calls anywhere in the new API code ---


def test_no_network_calls_in_api_package():
    import app.api.routes_analyze as routes_module
    import app.api.schemas as schemas_module

    for module in (routes_module, schemas_module):
        source = open(module.__file__).read()
        for forbidden in ("requests.", "urllib", "http.client", "socket.", "virustotal", "abuseipdb"):
            assert forbidden not in source.lower(), (module.__name__, forbidden)


# --- honesty: API response never fabricates confidence/ATT&CK/compromise fields ---


def test_response_has_no_fabricated_security_claims(multi_packet_pcap_path: Path):
    response = _upload(multi_packet_pcap_path)
    body = response.json()
    for forbidden_key in ("attack_technique", "confidence", "attacker_identity", "malware", "compromised"):
        assert forbidden_key not in body