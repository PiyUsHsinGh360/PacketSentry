# PS-001 pre-merge review

The documented baseline reproduces on this Windows installation. The two cache-write warnings affect pytest metadata. They do not block merging the documentation.

## Scope and integrity

Reviewed wp/PS-001 from merge base `a5a9ede3a57f7951438425a74cc6c604dd1cc303` through `cb05ddee953d931c39b90389327e983a7a498ba0`. Checked the package, the complete diff and per-commit paths, then the acceptance report against fresh runs.

- 59856db recorded the baseline before 0468aae corrected the README. The previous 501-test and two-view claims conflict with collection and the five branches in frontend/src/App.tsx:65–82.
- 0468aae, 47b4992 and cb05dde also record progress and acceptance. The implementation request explicitly authorized the two report paths and branch name. No out-of-scope edits found. The pre-existing untracked STATE.md, audit and review paths remained visible.
- `git diff --exit-code a5a9ede cb05dde -- packetsentry/backend packetsentry/frontend` returned 0. No changed assertions, skips, test selection, error handlers, dependencies or application logic. Both range and working-tree whitespace checks passed.
- The report discloses its shutdown warning and cache failures. I found no suppressed failure in the diff. I checked fresh native command exit statuses and verified listener release independently.

## Acceptance evidence

Commands use the installed environments in packetsentry/backend and packetsentry/frontend. Python below means `.venv/Scripts/python.exe`. Review timings are from this run.

Criterion | Result | Independent evidence
---|---|---
Environment and direct pins | MET | Python -V gave 3.12.7. All eight documented pins match requirements.txt. Python -m pip check reported no broken requirements. Get-Service npcap showed Running.
Collection and normalization | MET | Python -m pytest --collect-only -q collected 509 in 1.69 s. Python -m pytest -q tests/test_normalization_service.py passed 23 in 0.29 s with two warnings.
Fixture decision | MET | Inline Python called normalize_packet with the test IP pair and eight shapes from BASELINE.md. Implicit and explicit Ethernet addresses each passed 8/8 in memory and 8/8 after Ether(bytes(packet)) reconstruction. Keeping the fixtures is justified.
Full suite | MET | Python -m pytest -q passed 509 in 4.72 s, zero skips, two warnings.
Frontend versions and lock | MET | node --version v22.17.1, npm.cmd --version 10.5.0. Get-FileHash package-lock.json matched the documented SHA-256 exactly. Lock version 3 and both React ranges match.
Lint, type check and build | MET | npm.cmd run lint exited 0. npm.cmd run build completed tsc -b and Vite 5.4.21, 100 modules in 2.97 s.
Native startup and shutdown | MET | Ordinary Windows session, direct Python -m uvicorn app.main:app --host 127.0.0.1 --port 8000, no scratch launcher or adapter workaround. A separate PowerShell process ran Invoke-RestMethod http://127.0.0.1:8000/api/health and returned status ok, service PacketSentry, version 0.1.0. Port 8000 was free before launch and after stopping the review process tree.
Clean installation and second host without provider | NOT VERIFIED | Only the existing Npcap-enabled Windows installation was available. The package explicitly permits this open portability check.

## Non-blocking follow-up

Pytest reported WinError 5 when writing nodeids and stepwise under backend/.pytest_cache/v/cache. Check cache ownership before relying on cached reruns. Repeat the documented launch and tests on a clean second Windows machine without Npcap before claiming provider-independent startup. No required merge corrections.

APPROVED WITH NON-BLOCKING ISSUES
