# PS-001 · Baseline stabilisation

Day 4 · Sol 6.2 · wp/PS-001-baseline · AUD-BASE-001 · D1

## Objective and boundaries

Make an ordinary Windows checkout reproducible for the next package. Read README.md, backend/requirements.txt, backend/pytest.ini, backend/tests/test_normalization_service.py:180–285, frontend/package.json, frontend/package-lock.json and the baseline classification in docs/review/B_VERIFICATION.md. Paths start at packetsentry. Allowed changes only README.md, docs/architecture/BASELINE.md (new), backend/tests/test_normalization_service.py if the comparison below justifies it, and an append-only checkpoint in docs/STATE.md. Preserve existing dependency choices and uncommitted work.

## Failing case first

Start with git status --short and record HEAD. Compare documented test count and page claims in README against collection and frontend/src/App.tsx. Record the discrepancy before editing. For a failing fixture, inspect the normalization warning and compare its implicit Ether source and destination with a fixture using explicit locally administered unicast addresses. Use a second ordinary Windows host without the optional live adapter provider when available. The restricted setup is diagnostic evidence only. Never skip or weaken a test, install an adapter workaround, or manufacture a product change to turn a passing baseline green.

## Design

Document supported launcher, working directories, installed Python/Node/npm versions, direct pins, lockfile SHA-256, capture provider availability, observed startup and exact check output. Separate unknown clean-install behavior from the local baseline. If the address comparison isolates a fixture dependency, change only those fixture addresses, keep the original test assertions and verify serialized fixtures as a control. Otherwise deliver documentation alone.

## Acceptance commands

Future PowerShell commands from packetsentry, with ordinary Windows permissions and existing installations.

~~~powershell
git status --short
git rev-parse HEAD
Push-Location backend
.venv/Scripts/python.exe -V
.venv/Scripts/python.exe -m pip check
.venv/Scripts/python.exe -m pytest --collect-only -q
.venv/Scripts/python.exe -m pytest -q tests/test_normalization_service.py
.venv/Scripts/python.exe -m pytest -q
Pop-Location
Push-Location frontend
node --version
npm.cmd --version
Get-FileHash package-lock.json
npm.cmd run lint
npm.cmd run build
Pop-Location
git diff --check
~~~

Stop at any failing command and retain its output. Require all original tests passing, no new skips, successful type/build and lint. From backend start .venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 and check Invoke-RestMethod http://127.0.0.1:8000/api/health in another shell. Stop that server. Reviewer verifies the command log and any fixture-only diff. Mark the second-host check UNVERIFIED until run.

## Rollback

Revert the package commit on its branch. Preserve the failure record in the checkpoint. Block PS-002 for an unexplained native failure.
