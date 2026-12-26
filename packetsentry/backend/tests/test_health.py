"""Tests for the GET /api/health endpoint."""
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_returns_200():
    response = client.get("/api/health")
    assert response.status_code == 200


def test_health_reports_correct_service_name():
    response = client.get("/api/health")
    body = response.json()
    assert body["service"] == "PacketSentry"


def test_health_status_is_ok():
    response = client.get("/api/health")
    body = response.json()
    assert body["status"] == "ok"


def test_health_includes_version_field():
    response = client.get("/api/health")
    body = response.json()
    assert "version" in body
    assert isinstance(body["version"], str)
    assert len(body["version"]) > 0
