"""
PacketSentry backend entrypoint.

Stage 1 scope: application wiring, CORS for the local frontend dev
server, and the health check route only. PCAP ingestion, flow
reconstruction, detection, and ATT&CK/progression routes are added in
later stages and registered here the same way routes_health is.

Stage 14 adds the versioned /api/v1 analysis route on top of Stage
13's stable analyze() boundary - see app/api/routes_analyze.py.
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes_analyze import router as analyze_router
from app.api.routes_evaluation import router as evaluation_router
from app.api.routes_health import router as health_router
from app.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.service_name,
    version=settings.version,
    description=(
        "PacketSentry - a lightweight, explainable, PCAP-based network "
        "threat detection and investigation tool. Defensive analysis "
        "only; all processing is local."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router, prefix="/api", tags=["health"])
app.include_router(analyze_router, prefix="/api/v1", tags=["analyze"])
app.include_router(evaluation_router, prefix="/api/v1", tags=["evaluation"])