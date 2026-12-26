"""
Health check endpoint.

This is the only functional API route in Stage 1. It exists so the
frontend (and later, CI/monitoring) can confirm the backend is up and
report which version is running - the version is read from the single
Settings source of truth in app/config.py, never hardcoded here.
"""
from fastapi import APIRouter
from pydantic import BaseModel

from app.config import get_settings

router = APIRouter()


class HealthResponse(BaseModel):
    """Structured response body for GET /api/health."""

    status: str
    service: str
    version: str


@router.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return service status, name, and version."""
    settings = get_settings()
    return HealthResponse(
        status="ok",
        service=settings.service_name,
        version=settings.version,
    )
