# PacketSentry

A lightweight, explainable, PCAP-based network threat detection and
investigation tool. PacketSentry reconstructs network behavior from
packet captures and surfaces suspicious communication patterns through
protocol analysis, behavioral heuristics, and evidence correlation.

> **Defensive analysis tool.** PacketSentry analyzes evidence from
> packet captures you already have — it does not perform scanning,
> exploitation, credential theft, or any offensive action. All
> processing is local; capture data is never sent to an external
> service by default.

## Current status

**Stage 23 of the development roadmap.** Backend is feature-complete
through Stage 17 (ingestion → detection → correlation → risk scoring
→ API → HTML reporting → an internal evaluation harness), audited and
hardened, with a 501-test suite confirmed locally by the developer —
unchanged since Stage 17. The frontend has progressed through Stage 22
(sidebar + top bar shell, a findings workspace with filtering/sorting,
and a full per-finding evidence/investigation view) and Stage 23
(responsive + robustness hardening — an off-canvas nav drawer below
the `lg` breakpoint, narrow-viewport layout fixes, and a systematic
technical-string overflow audit):

- A working backend (`GET /api/health`, `POST /api/v1/analyze`,
  `POST /api/v1/analyze/report`) and a frontend application shell
  (sidebar + top bar) with two functional pages — Overview (backend
  status) and Analyze (upload a capture, see real findings with a
  full evidence/investigation view) — plus honest "not yet available"
  placeholders for Findings, Reports, and Evaluation.
- A reusable design system (Card, Button, Badge, SeverityBadge,
  StatusIndicator, PageContainer, EmptyState, Spinner, Alert) with the
  full color/spacing/typography token set, now responsive across
  desktop, laptop, tablet, and narrow/mobile widths.
- No findings persistence, report consumption in the frontend, or
  MITRE ATT&CK mapping yet — those are future stages.

See `docs/PROJECT_STATE.md` for the exact current state and
`docs/DEVELOPMENT_LOG.md` for stage-by-stage history.

## Planned capabilities

- PCAP/PCAPNG import and safe parsing
- Flow reconstruction and protocol analysis (DNS, TCP/UDP, HTTP, ARP)
- Six detection categories: port scanning, DNS tunneling, C2
  beaconing, brute-force indicators, suspicious outbound
  communication, and ARP spoofing indicators
- Evidence-backed, explainable risk scoring
- Optional MITRE ATT&CK mapping per finding, with confidence and
  stated limitations
- A PacketSentry-native "Attack Progression" estimate and chronological
  "Attack Story" timeline, clearly distinguished from MITRE ATT&CK itself
- An investigation dashboard, finding detail pages, network view, and
  JSON/HTML/PDF reporting

## Architecture overview

```
PCAP → Ingestion → Normalization → Flow Reconstruction → Protocol
Analyzers → Feature Extraction → Detection Engine → Evidence
Correlation → Risk Scoring → Findings (SQLite)
   → ATT&CK Mapper / Attack Progression Analyzer
   → REST API → Investigation Dashboard → Reporting
```

Full detail in `docs/ARCHITECTURE.md`.

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11+, FastAPI, Pydantic |
| Packet parsing | Scapy (streaming `PcapReader`) |
| Data analysis | Pandas / NumPy (used only where genuinely needed) |
| Database | SQLite |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS |
| Reporting | Jinja2 (HTML), built on top for PDF |

## Development status

Actively developed in staged increments (see `docs/PROJECT_STATE.md`
for the current stage and `docs/CONTEXT_HANDOFF.md` for what a new
development session needs to continue correctly).

## Running it locally

### Backend

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Verify: open `http://127.0.0.1:8000/api/health` — expect
`{"status":"ok","service":"PacketSentry","version":"0.1.0"}`.

Run tests:

```bash
cd backend
pytest
```

Expect 501 passed.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open the URL Vite prints (default `http://localhost:5173`). With the
backend running, the header should show "Connected"; if the backend
isn't running, it shows "Unavailable" with guidance to start it.

## Disclaimer

PacketSentry is a defensive, evidence-first analysis tool built as a
cybersecurity portfolio and MSc-application project. It is not a
replacement for Wireshark, Snort, Suricata, or a commercial SIEM/IDS.
