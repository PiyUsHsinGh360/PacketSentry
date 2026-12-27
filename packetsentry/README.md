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

This Windows development prototype serves five views. Overview summarizes
session activity, Analyze accepts a capture, and Findings displays evidence
from the session. Reports generates HTML from a separate upload. Evaluation
runs the built-in synthetic examples. Refreshing the page clears session history.

The backend exposes GET /api/health, POST /api/v1/analyze,
POST /api/v1/analyze/report and GET /api/v1/evaluation.
See the [Windows baseline](docs/architecture/BASELINE.md) for verified
versions, test commands and environment limits.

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

## Planned architecture

```
PCAP → Ingestion → Normalization → Flow Reconstruction → Protocol
Analyzers → Feature Extraction → Detection Engine → Evidence
Correlation → Risk Scoring → Findings (SQLite)
   → ATT&CK Mapper / Attack Progression Analyzer
   → REST API → Investigation Dashboard → Reporting
```

Full detail in `docs/ARCHITECTURE.md`.

## Current technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11+, FastAPI, Pydantic |
| Packet parsing | Scapy (streaming `PcapReader`) |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS |
| Reporting | Jinja2 (HTML) |

## Running it locally

Open two PowerShell windows in the packetsentry directory. For a fresh
environment, use Python 3.12 to create the virtual environment and install
requirements. Existing installations can start at the server command
from the backend directory.

~~~powershell
Set-Location backend
py -3.12 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

Check the service in the second window. On a fresh checkout, run
npm.cmd ci in frontend before starting Vite.

~~~powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health
Set-Location frontend
npm.cmd run dev
~~~

Open http://localhost:5173. From `backend`, run
`.venv/Scripts/python.exe -m pytest -q`. The PS-001 baseline collected 509 tests.

## Disclaimer

PacketSentry is a defensive, evidence-first analysis tool built as a
cybersecurity portfolio and MSc-application project. It is not a
replacement for Wireshark, Snort, Suricata, or a commercial SIEM/IDS.
