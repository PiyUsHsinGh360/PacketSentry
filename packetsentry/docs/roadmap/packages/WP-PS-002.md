# PS-002 · One active run

Days 5–7 · Astra 6.3 · wp/PS-002-run-identity · depends on accepted PS-001. AUD-DATA-001, AUD-COR-002, AUD-UX-001, REV-001. Apply D2 and the RunManifest contract.

## Files

From packetsentry read backend/app/analysis/{analysis_model,analyzer}.py, backend/app/api/{schemas,routes_analyze}.py, frontend/src/App.tsx, frontend/src/pages/{Analyze,Findings,Overview,Reports}.tsx, frontend/src/session/types.ts, frontend/src/api/{analyze,types}.ts, frontend/src/findings/FindingsList.tsx and docs/review/scratch/ui-components.cjs for the earlier oracle.

Allow changes only to those application files, new backend/app/analysis/run.py, backend/tests/test_run_identity.py, frontend/src/session/run.ts, frontend/tests/run.test.cjs and an append-only docs/STATE.md checkpoint. Keep review scripts read-only. Use installed TypeScript and Node’s test runner.

## Failing cases first

1. Two different byte sequences with the same filename must yield distinct digests. Identical bytes renamed on a new attempt must give the same digest and a different run UUID. Independently compute the expected digest with hashlib over the fixture bytes. Check an equal-length path replacement after intake cannot change the sealed bytes.
2. Drive actual Analyze callbacks with controlled promises as in the earlier oracle. Submit A, drop B, finish B then A. Assert only B is selected, displayed and eligible for export. Repeat with A failing last, selection cleared, navigation away and both results carrying finding-0001. Test retained detector errors and skipped counts after a quiet result.
3. Capture the current failures before implementing. The old harness asserts the bug. New assertions must require correct behavior, including the rendered filename and warnings.

## Design and handoff

Day 5 build a pure bounded stream-to-snapshot function and typed manifest factory. Reserve digest for complete input, avoid retaining bytes in public models, generate the attempt UUID once at submission. Test the byte adapter directly until PS-003 supplies the validated reader. Never bind a client-supplied digest to a separately analyzed upload.

Day 6 move ownership into App and a pure session reducer. Invalidate on selection/reset, cancel the previous fetch and guard every completion by attempt ID. Clear download and preview state together. Day 7 render only the active result throughout the session, scope React keys by run and finding and carry coverage into the quiet state. Hide candidate exports until PS-008. Keep the development v1 transport usable with identity explicitly unavailable until v2 supplies a verified manifest. Never infer it from the filename.

## Acceptance

~~~powershell
Push-Location backend
.venv/Scripts/python.exe -m pytest -q tests/test_run_identity.py tests/test_api_analyze.py tests/test_api_report.py
Pop-Location
Push-Location frontend
node --test tests/run.test.cjs
npm.cmd run lint
npm.cmd run build
Pop-Location
git diff --check
~~~

Require both completion orders, stale errors, repeated content, repeated names, reset and partial-state assertions to pass. Fresh reviewer checks that no component reads a previous result and no unverified export can be saved. Re-run the PS-001 suite before merging.

## Rollback

Keep the new adapter additive. Disable the candidate entry point and revert this package as a unit, including shared types. Clear transient state on reload. Never use a legacy analysis as a verified run.
