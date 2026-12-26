# PacketSentry — Architecture (Summary)

Full rationale lives in the Stage 0 and Stage 0 Revision planning
documents delivered outside the repo; this file is the living,
implementation-facing summary kept in sync with what's actually built.

## Pipeline

```
PCAP → Ingestion → Normalization → Flow Reconstruction → Protocol
Analyzers → Feature Extraction → Detection Engine → Evidence
Correlation → Risk Scoring → Findings Store (SQLite)
   → ATT&CK Mapper / Attack Progression Analyzer (read-only, over Findings)
   → REST API (FastAPI) → Investigation Dashboard (React) → Reporting
```

Two hard rules carried through every layer:
1. The backend owns all security logic — the frontend only renders.
2. Every layer is independently testable in isolation.

## Stack

- **Backend**: Python 3.11+, FastAPI, Pydantic, pytest, SQLAlchemy
  (added when persistence is needed), Scapy (`PcapReader`, streaming —
  not `rdpcap`) for packet parsing.
- **Frontend**: React 18 + TypeScript, Vite, Tailwind CSS.
- **Database**: SQLite. No packets are persisted, only flows and
  findings.
- **Reporting**: Jinja2 → HTML, then PDF on top of the same template.

## Naming

Internal code uses `attack` (e.g. `attack_tactic_id`, `routes_attack.py`).
The UI always displays the official framework name, **MITRE ATT&CK**.

## Scapy boundary

Exactly two modules import Scapy directly: `app/ingestion/pcap_reader.py`
(file I/O and streaming) and `app/normalization/service.py` (packet
content interpretation). Nothing else in PacketSentry should import
Scapy - everything downstream of normalization consumes the canonical
`Packet` model (`app/normalization/packet_model.py`). `app/flows/`
consumes `Packet`/`NormalizationResult` only, never Scapy.

## Flow identity (Stage 4)

A Flow's identity is `(ip_version, transport_protocol, endpoint_low,
endpoint_high)` where the two endpoints are canonically sorted (by
`(ip, port)`, with port treated as `-1` when absent for ICMP) so that
A→B and B→A packets always resolve to the same flow regardless of
which side sent the first packet. Direction (`forward_endpoint` /
`reverse_endpoint`) is tracked separately from the sorted identity and
reflects the actual first-observed sender. ARP is excluded (no IP
layer, not a flow); ICMP is supported with `port=None` on both
endpoints rather than being forced into a port-based model. TCP
session/state-machine splitting (treating FIN-then-new-SYN as a new
logical flow) is explicitly out of scope for Stage 4 - every packet
sharing a flow's identity for the life of the capture belongs to one
Flow object. See DECISION_LOG ADR-014.

## Detection Framework (Stage 6)

Foundation only — no real detector logic. Implemented in
`backend/app/detection/`.

- **`FeatureSet`** — read-only bundle of `flow_features`/`host_features`/
  `window_features` (composes Stage 5's models, doesn't duplicate them).
- **`Detector`** (ABC) — `metadata` property (`DetectorMetadata`) +
  `detect(features, config) -> list[RawDetection]`.
- **`RawDetection`** — evidence-first output: `observed_metrics`,
  `triggering_conditions`, `explanation`, `evidence_packet_indices`,
  `affected_flow_keys`/`affected_hosts`. `confidence` is `None` unless
  a detector explicitly computes one — Stage 6 never fabricates it.
  `observed_at` comes from capture data, never wall-clock time.
  Deliberately NOT a scored/ATT&CK-mapped Finding — that's a later layer.
- **`DetectorRegistry`** — deterministic registration-order execution;
  duplicate `detector_id` is an explicit `DuplicateDetectorError`, never
  a silent overwrite.
- **`DetectionEngine`** — runs enabled detectors in registration order;
  one detector's exception is captured as a structured
  `DetectorExecutionError` and does not prevent other detectors' results
  from being returned.

Stages 7–10 will implement real detectors against this framework;
none exist yet — see `docs/DETECTION_CATALOG.md`.

## Current Implementation Status

| Layer | Status |
|---|---|
| Ingestion | Implemented — `app/ingestion/` (validate, stream, inspect, structural integrity via `structural_validator.py`) |
| Normalization | Implemented — `app/normalization/` (raw Scapy packet → canonical `Packet`) |
| Flow reconstruction | Implemented — `app/flows/` (bidirectional Flow reconstruction from normalized packets) |
| Feature extraction | Implemented — `app/features/` (flow/host/window features, no detection logic) |
| Detection engine | Implemented — `app/detection/` (Detector interface, registry, execution engine; all 6 real detectors registered) |
| Detectors (x6) | 6/6 implemented — Port Scan (Stage 7), DNS Tunneling (Stage 8), Beaconing (Stage 9), Brute Force / Suspicious Outbound / ARP Spoofing (Stage 10) |
| Evidence Correlation | Implemented — `app/correlation/` (Stage 11; deterministic, rule-based grouping of `RawDetection[]` into `CorrelatedFinding[]` — see DETECTION_CATALOG.md) |
| Risk Scoring / Findings | Implemented — `app/findings/` (Stage 12; deterministic heuristic `risk_score` [0-100], `Severity`, `EvidenceConfidence` — see DETECTION_CATALOG.md) |
| Analysis Orchestration | Implemented — `app/analysis/` (Stage 13; `analyze(path) -> AnalysisResult`, the single application-level entry point above the full pipeline — see DETECTION_CATALOG.md) |
| Findings Store (persistence) | Not implemented (future stage) |
| ATT&CK mapping | Not implemented (future stage) |
| Attack progression / story | Not implemented (future stage) |
| REST API | Health check + `POST /api/v1/analyze` + `POST /api/v1/analyze/report` (Stage 14/15; thin adapters over `analyze()`, see ADR-025/ADR-026) + `GET /api/v1/evaluation` (Stage 26; thin, read-only adapter over the existing evaluation harness, see ADR-028) |
| Frontend | Application shell (`AppShell` = `Sidebar` + `TopBar` + content area) with real Analyze, Findings, Reports, and Evaluation workflows (Stage 18 foundation through Stage 26) consuming `GET /api/health`, `POST /api/v1/analyze`, `POST /api/v1/analyze/report`, and `GET /api/v1/evaluation`. |
| Reporting | Implemented (HTML only) — `app/reporting/` (Stage 15; `render_html_report()`, see ADR-026). PDF generation on top of the same template is a documented future extension point, not yet implemented. |
| Detector Evaluation Harness | Implemented and now frontend-visible — `app/evaluation/` (Stage 16; `evaluate_detectors()`, precision/recall/F1 per detector against a labeled corpus — see ADR-027), exposed read-only via `GET /api/v1/evaluation` (Stage 26 — see ADR-028). Does not change any detector's default configuration. |

See PROJECT_STATE.md for the current stage and DEVELOPMENT_LOG.md for
history.