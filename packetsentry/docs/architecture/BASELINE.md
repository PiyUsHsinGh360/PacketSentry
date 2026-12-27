# PS-001 Windows baseline

At revision `a5a9ede3a57f7951438425a74cc6c604dd1cc303`, README lines 16–39 and 109 described 501 tests and two functional pages. Native collection returned `509 tests collected in 1.86s`. The view branches in frontend/src/App.tsx lines 65–82 mount Overview, Analyze, Findings, Reports and Evaluation. This is a source check of the five views.

## Reproduce on an existing Windows installation

Start in `packetsentry` with ordinary Windows permissions. In `backend`, use the project virtual environment directly. The recorded environment had Python 3.12.7 and the npcap service was running. Check with `Get-Service npcap`. Second-host performance and startup without a capture provider are UNVERIFIED. If startup stalls, record the provider state, Python version and where import stops before drawing conclusions about the application.

~~~powershell
.venv/Scripts/python.exe -V
.venv/Scripts/python.exe -m pip check
.venv/Scripts/python.exe -m pytest --collect-only -q
.venv/Scripts/python.exe -m pytest -q tests/test_normalization_service.py
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

In a second PowerShell window run `Invoke-RestMethod http://127.0.0.1:8000/api/health`. Stop the server with Ctrl+C after the check.

Direct pins from backend/requirements.txt are fastapi==0.115.6, uvicorn[standard]==0.32.1, pydantic==2.10.3, pytest==8.3.4, httpx==0.28.1, python-multipart==0.0.20, jinja2==3.1.6 and scapy==2.6.1. Transitive Python package versions can vary between fresh installations.

In `frontend` run the following against installed dependencies. This host used Node v22.17.1 and npm 10.5.0. The version 3 package-lock.json SHA-256 was `ECB9D45B44E287D269F9C7D3AF2AB9778507BF336187A48414036787A43B531A`. React and react-dom both declare ^18.3.1. Use package.json for development dependency ranges.

~~~powershell
node --version
npm.cmd --version
Get-FileHash package-lock.json
npm.cmd run lint
npm.cmd run build
~~~

## Fixture decision

The native comparison used the IP addresses at tests/test_normalization_service.py lines 18–19, with implicit Ether addresses and the explicit locally administered pair at lines 16–17. For each, normalize_packet accepted all eight shapes in memory and all eight after Ether(bytes(packet)) reconstruction. Shapes covered SYN, SYN+ACK, FIN+ACK, RST, bare IPv4, TCP/80, UDP/53 and ICMP. No native normalization warning appeared. This supports keeping the existing fixtures. See [PS-001](../reports/PS-001.md) for the execution log and limitations.
