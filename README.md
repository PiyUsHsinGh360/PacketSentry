# FORENSICQ

A local network forensics tool that turns PCAP and PCAPNG files into prioritized findings and self-contained HTML reports.

I’m building FORENSICQ to study how much I can infer from network metadata. A regular connection interval might indicate a beacon or a routine health check. I want to see which observations triggered an alert, how they fit together and what I still need to check in the capture.

## Working with a capture

Upload a capture in **Analyze**. **Overview** summarizes the latest complete analysis. Open **Findings** to filter by severity or detector, sort by priority and expand the evidence behind a score.

![Overview of detector activity for synthetic traffic](images/overview.png)

![Findings workspace with a correlated finding from the lab capture](images/findings.png)

In **Evaluation**, inspect per-detector results on built-in synthetic scenarios. In **Reports**, select a capture to run a separate analysis, preview the report and download it as HTML. Selecting a file on either upload page clears the previous workspace results.

![Evaluation of the six detectors on synthetic scenarios](images/evaluation.png)

![Report preview and HTML download controls](images/report.png)

## Architecture

The browser sends the file to a loopback API. The backend checks the temporary upload, decodes frames and groups traffic into bidirectional flows. ARP records follow a separate path. Detectors consume derived features, and related signals can contribute to a single finding.

![FORENSICQ processing stages and browser to API trust boundary](images/architecture.svg)

```mermaid
flowchart TD
    A[Untrusted PCAP or PCAPNG] --> B[React file picker]
    B -->|Loopback HTTP| C[FastAPI upload and validation]
    C --> D[Scapy decoding and normalization]
    D --> E[Flows and ARP records]
    E --> F[Features and six detectors]
    F --> G[Correlation and priority scoring]
    G -->|Analyze| H[JSON findings in React]
    G -->|Reports| I[Jinja2 HTML preview and download]
```

**Stack** — Python, FastAPI, Pydantic, Scapy and Jinja2 on the backend. React, TypeScript, Tailwind CSS and Vite on the frontend.

## Detection methods

| Detector | Evidence considered |
| --- | --- |
| Port scan | Connection attempts across ports or hosts |
| DNS tunneling | Query length and character entropy |
| Beaconing | Recurring connections and the regularity of their intervals |
| ARP spoofing | Conflicting IP and MAC address mappings |
| Brute force | Repeated connections to services associated with authentication |
| Suspicious outbound | Destination and port rarity in the observed traffic |

The score helps me decide what to inspect first. It does not estimate the probability of compromise. Connection attempts alone cannot establish whether a login succeeded or failed.

## Run on Windows

Use Python 3.12, Node.js 22 with npm, and Git. My Windows test machine has Npcap installed. Install dependencies with internet access. Keep both servers on loopback and use a trusted machine.

In PowerShell, start the API from the repository root.

```powershell
cd packetsentry\backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second PowerShell window, start the interface from the repository root.

```powershell
cd packetsentry\frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1
```

Open [FORENSICQ](http://127.0.0.1:5173). The [health endpoint](http://127.0.0.1:8000/api/health) retains the original service name, PacketSentry. Use a small capture you have permission to inspect. Treat exported reports as sensitive.

## Tests

From the repository root after setup, run the backend tests, frontend lint, TypeScript checks and production build.

```powershell
cd packetsentry\backend
.\.venv\Scripts\python.exe -m pytest -q
cd ..\frontend
npm.cmd run lint
npm.cmd run build
```

The build runs `tsc -b` before Vite. For a manual check, analyze one capture, select a different file and confirm the first result disappears. Then select the intended file in Reports and open the downloaded HTML offline.

## Current limitations

- File analysis only. Processing holds packet data in memory. The 2 GiB validation ceiling is not a tested capacity guarantee.
- Missing, unsupported or malformed frames can affect timing and coverage. Check important findings against the source capture.
- Synthetic scenarios exercise specific rules. They do not establish detection accuracy on real networks.
- The workspace is temporary. Reports reprocess the selected file and have no binding to an earlier run.

## Roadmap

I’m continuing development with new features and improvements, starting with capture identity, clearer coverage information and more precise references to original frames.
