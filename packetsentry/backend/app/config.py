"""
Centralized application configuration for PacketSentry.

This module is the single source of truth for application metadata
(name, version) and runtime settings. No other module should hardcode
these values - they should import Settings from here.
"""
from functools import lru_cache

from pydantic import BaseModel


class Settings(BaseModel):
    """Application-wide settings for PacketSentry backend."""

    service_name: str = "PacketSentry"
    version: str = "0.1.0"

    # Development server configuration.
    # Bound to localhost only - PacketSentry is a local, single-analyst
    # tool and is not designed to be exposed on a network interface.
    host: str = "127.0.0.1"
    port: int = 8000

    # Origins allowed to call the API during local development.
    # The Vite dev server defaults to port 5173.
    cors_allowed_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # --- Ingestion (Stage 2) ---

    # Local, gitignored directory where uploaded/processed capture
    # files live. Never committed to version control.
    captures_dir: str = "data/captures"
    reports_dir: str = "data/reports"

    # Ingestion streams packets via Scapy's PcapReader (constant memory),
    # so this limit is NOT a memory-safety requirement. It exists only
    # to reject an obviously-wrong upload (e.g. a multi-gigabyte file
    # that isn't actually a capture) quickly, before spending time
    # scanning it. Configurable rather than hardcoded, and documented
    # here rather than left as an unexplained magic number.
    max_capture_file_size_bytes: int = 2 * 1024 * 1024 * 1024  # 2 GiB

    # --- Feature extraction (Stage 5) ---

    # Default width of a time window for WindowFeatures aggregation.
    # Configuration-driven rather than hardcoded so later detectors
    # (and their thresholds) can be tuned without touching the feature
    # layer itself. 60s is a reasonable general-purpose default for an
    # offline investigation tool; callers may override it per-call.
    feature_window_seconds: float = 60.0


@lru_cache
def get_settings() -> Settings:
    """
    Return the application Settings singleton.

    Cached so the same Settings instance is reused across requests
    instead of being re-constructed on every call.
    """
    return Settings()
