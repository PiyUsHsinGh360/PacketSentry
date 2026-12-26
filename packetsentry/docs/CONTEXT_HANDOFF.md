# PACKETSENTRY — CONTEXT HANDOFF

Read this file first. Then read PROJECT_STATE.md. Only after that,
read files directly relevant to the requested task. Do not read the
entire repository or reconstruct old conversations.

## Project
PacketSentry — a lightweight, explainable, PCAP-based network threat
detection and investigation tool. Defensive analysis only, local-only
processing, evidence-first findings.

## User
Non-coder. Claude implements everything; user runs commands and
reports results/errors back.

## Current Stage
Stage 30 — Premium SOC Workstation Density Pass: implementation
complete, **frontend-only, zero backend files modified**. A
composition/density pass on top of Stage 29's visual system, driven
by a second reference-screenshot review: the Overview page was
rebuilt from an explanatory landing page into a real-data command
center (`App.tsx` now passes `sessionAnalyses` to it too - read-only,
same array `Findings.tsx` already used - so it can show a 6-tile stat
row and a session-activity panel built entirely from real, already-
in-memory session data plus fixed product facts, never a new metric);
`PageContainer` widened and tightened; `Card` gained a `padding="sm"`
compact variant; every page's vertical rhythm tightened; `FindingCard`
now also shows contributing detector(s) and observed time range in its
collapsed row. See `docs/DEVELOPMENT_LOG.md`'s Stage 30 entry for full
file-by-file detail.

**Verification gap, same as Stage 28/29:** no network egress in this
container. Neither the real frontend toolchain nor `pytest` could run.
A standalone-`tsc` best-effort check produced only the same two
pre-existing `@types/react`-absence artifacts already noted for
Stage 29 - nothing new. **Tell the user explicitly to run the real
build/test/lint commands locally and view the app in a browser** -
this stage is specifically about visual density/composition, which
cannot be judged by any tool available in this container.

## Prior Stage (Stage 29)
Stage 29 — Major Frontend Visual/UX Transformation: implementation
complete, **frontend-only, zero backend files modified**. A
product-wide visual system upgrade against a reference screenshot's
visual language (dark atmospheric purple/indigo/blue background,
layered translucent panels, bold accent gradient on the one primary
CTA, premium sidebar/top bar) - all real PacketSentry data/workflow,
no fabricated metric, chart, or business concept copied from the
reference. Key additions: `index.css`'s `.app-atmosphere` (fixed,
`aria-hidden`, `motion-safe`-gated background layer) and `.panel-inset`/
`.panel-glow`; `tailwind.config.js`'s `accent.violet`, `surface.sunken`,
`panel`/`glow-accent` shadows; new `design-system/PageHeader.tsx` and
`design-system/StatChip.tsx`, now used by all five pages; `Card`/
`Button`/`Badge`/`SeverityBadge` all restyled; `FindingCard.tsx` gets a
severity-colored left rail; `FindingsSummary.tsx` restyled into
per-severity stat blocks (same underlying counts, no new data).
`ReportPreview.tsx`'s security-critical internals (`sandbox=""`, blob
URL lifecycle) are unchanged - only a purely cosmetic `className` edit
and an external chrome header built in `Reports.tsx`.

**Verification gap, same as Stage 28:** no network egress in this
container. Neither `npm install`/`tsc -b`/`npm run build`/`eslint` nor
`pip install`/`pytest` could run. As an additional (not equivalent)
check, the standalone `typescript` compiler already present in this
environment was run directly against the source tree; every diagnostic
produced was confirmed to be a pre-existing artifact of missing
`@types/react` (identical diagnostics appear on unedited Stage 28
files), not a real error. **Tell the user explicitly to run the real
build/test/lint commands locally, and to actually view the app in a
browser, before treating Stage 29 as verified** - visual quality
specifically cannot be confirmed by any tool available in this
container.

## Prior Stage (Stage 28)
Stage 28 — Product Cohesion, Investigation Workflow Refinement & Final
Frontend Polish: implementation complete, **frontend-only, zero
backend files modified**. Scope: closes the Analyze → Findings →
Reports/Evaluation navigation loop, extends `pages/Overview.tsx` to
reflect all five real product surfaces, and deletes `pages/
ComingSoon.tsx`, a grep-confirmed dead placeholder file. See
`docs/DEVELOPMENT_LOG.md`'s Stage 28 entry for full detail.

## Prior Stage (Stage 27)
Stage 27 — Final Product-Quality Hardening Pass: implementation
complete, **frontend-only, zero backend files modified**. Scope:
accessibility closure (skip-to-content link + `#main-content` target
in `layout/AppShell.tsx`; drawer focus move-in/trap/restore in
`layout/Sidebar.tsx`; a new shared `design-system/
VisuallyHiddenStatus.tsx` live region wired into `Analyze.tsx`/
`Reports.tsx`/`Evaluation.tsx` for success-completion announcements;
`aria-label` on both PCAP file inputs; `aria-busy` on the two primary
async buttons) and a large-result performance improvement
(`components/FindingCard.tsx` wrapped in `React.memo`). No detector,
engine, correlation, scoring, ingestion, normalization, feature-
extraction, or report-generation logic was touched — verified by
scope discipline, not by diffing, since the backend directory was
never opened for editing this stage.

Verification - **Claude-side execution**: `npx tsc -b` PASS (0
errors), `npm run build` PASS (Vite v5.4.21, 91 modules, up from
Stage 26's 90), `eslint .` PASS (0 problems). Backend `pytest`
re-run unchanged: **508 passed, 1 failed** —
`test_report_renderer.py::test_untrusted_host_field_is_html_escaped`
asserts a literal `"<script>"` substring appears in the rendered
report HTML, but `report.html.j2` contains no `<script>` tag at all
(grep-confirmed) — this is a **pre-existing discrepancy from the
Stage 26 "509 passed / 0 failed" baseline**, unrelated to Stage 27,
and was deliberately left unfixed since it's a backend test-file
question outside this stage's frontend-only scope. Flag this for the
user before assuming a fresh baseline. See DEVELOPMENT_LOG.md's Stage
27 entry for full detail, including the exact reasoning behind each
accessibility/performance change.

Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT for Stage 27's
interaction changes — reviewed at the source level against standard
WAI-ARIA authoring-practice patterns only.

Prior-stage functionality (report generation, the `sandbox=""` iframe
preview from a `blob:` URL with no `dangerouslySetInnerHTML`, session
findings aggregation, the responsive drawer) is confirmed intact -
Stage 27 only added the accessibility/performance changes described
above, on top of those existing files, and grep-confirmed no removal
of any of it.

Note: an earlier Stage 24 attempt, based on a different draft of that
stage's master prompt, was discarded mid-implementation at the user's
explicit request. The working tree was reset to the verified Stage 23
ZIP's exact contents (confirmed via a full-tree diff showing 0
differences) before the authoritative Stage 24 implementation was
written from scratch. Stage 25 continued cleanly from that verified
Stage 24 state.

## Completed
- Stages 1-6: core backend/ingestion/normalization/flows/features/
  detection-framework. **Confirmed green by user throughout.**
- Stage 7: `port_scan.py` — `PortScanDetector`. Per-group time
  windowing (ADR-017). **Confirmed green: 146 passed, 0 failed.**
- Stage 8: `dns_tunneling.py` — `DnsTunnelingDetector`. Small
  normalization/Flow/feature extension for DNS (ADR-018).
  **Confirmed green after one correction: 209 passed, 0 failed**
  (`_extract_dns()` was reading counts from DNS header fields instead
  of the actual parsed record lists - fixed).
- Stage 9: `beaconing.py` — `BeaconingDetector`. New generic
  `timing_stats.py` module; evaluates each group's full interval
  sequence rather than fixed windows (ADR-019). **Confirmed green:
  270 passed, 0 failed.**
- Stage 10: `brute_force.py`, `suspicious_outbound.py`,
  `arp_spoofing.py` — the final three detectors. New `ArpObservation`
  + `arp_features.py` (ARP has no Flow representation - ADR-020).
  **Confirmed green after two corrections: 351 passed, 0 failed**
  (ADR-021): (1) `BruteForceDetector` switched from fixed-window
  bucketing to gap-based clustering (`_cluster_by_gap`) - a continuous
  burst was being fragmented at bucket boundaries; (2)
  `SuspiciousOutboundDetector`'s test fixtures used RFC 5737
  documentation-range addresses, which `ipaddress.is_private`
  correctly (and intentionally) treats as non-public - the detector
  was never wrong, only the test addresses were changed.
- Stage 11: `app/correlation/` (`correlation_model.py`,
  `correlator.py`) - a new package sitting ABOVE `app/detection/`,
  never inside it. `correlate(detections, config) ->
  list[CorrelatedFinding]` groups `RawDetection`s via two rules:
  unconditional shared-flow-key/shared-packet-index overlap, and
  same-`affected_hosts[0]` correlation gated by a configurable
  temporal window (default 300s, ADR-022). Transitive grouping via a
  small union-find. **Confirmed green by user: 386 passed, 0 failed
  overall.**
- Stage 12: `app/findings/` (`finding_model.py`, `risk_scorer.py`,
  `finding_builder.py`) - a new package sitting ABOVE
  `app/correlation/`, never inside it. `build_findings()` maps each
  `CorrelatedFinding` 1:1 to a `Finding` (reusing `finding_id`
  verbatim), computing a deterministic heuristic `risk_score` (0-100,
  explicitly NOT a probability) from five bounded components - base
  strength is the MAX (never sum) across distinct detectors, the
  supporting-evidence/scope bonuses are capped and count DISTINCT
  detector_ids/hosts only (this is the double-counting defense,
  ADR-023). **Confirmed green by user: 422 passed, 0 failed overall.**
- Stage 13: `app/analysis/` (`analysis_model.py`, `analyzer.py`) - a
  new package sitting ABOVE `app/findings/`, the single top-level
  application boundary: `analyze(path) -> AnalysisResult` runs the
  complete existing pipeline (ingestion through risk scoring), reusing
  every layer's own public entry point unchanged - no detection,
  correlation, or scoring logic added anywhere. Split into `analyze()`
  (file I/O + ingestion-error wrapping) and
  `_analyze_normalized_results()` (the file-independent core -
  testable with synthetic objects, exactly like every other layer).
  Two-state `AnalysisStatus` (SUCCESS/INVALID_INPUT); detector-level
  failures are non-fatal, reusing `DetectionEngine`'s own existing
  per-detector isolation (`DetectorExecutionError`) rather than
  re-inventing it. Deliberately materializes the full
  `list[NormalizationResult]` (documented trade-off - two independent
  downstream consumers, flows and ARP observations, each need a full
  pass - ADR-024) unlike `normalize_capture`'s own streaming design.
  Zero changes to `DetectionEngine`, `DetectorRegistry`,
  `RawDetection`, any detector, the correlator, or the finding
  builder. 21 new tests, every scenario checked against the real,
  currently-configured detector default thresholds (not assumed) by
  reading the actual source before relying on it in a test.
  **Unverified by Claude-side execution at the time - since confirmed
  by every later stage building on top of it (Stage 14 through the
  user's 501-passed Windows run), so this is no longer an open
  question.**

## Currently Working
Backend: everything through Stage 17 confirmed working (501/0,
user-confirmed on Windows, unchanged and re-verified byte-for-byte
this stage). Stage 25 turned the Reports nav item into a real
report-generation workflow: `pages/Reports.tsx` consumes
`POST /api/v1/analyze/report` (inspected from actual backend source
first), generates an HTML report, and renders it in a `sandbox=""`
iframe from a `blob:` object URL - never `dangerouslySetInnerHTML`.
Download and "Generate another" complete the flow. No backend
involvement, no visual redesign, no new dependency, no report
persistence.
Frontend: the Stage 25 code was compiled, built, and linted by Claude
directly - not yet exercised against a live backend in an actual
browser by Claude or the user.

## Last Verified
Backend: `python -m pytest` 501 passed / 0 failed - USER-PROVIDED
WINDOWS VERIFICATION from an earlier round, unchanged and not re-run
this stage (backend untouched - diffed all 87 files under `backend/`
against the Stage 24 snapshot, 0 differences). Frontend: **CLAUDE-SIDE
EXECUTION** this round - `cd frontend && npm install` (235 packages),
then `npx tsc -b` (PASS, 0 errors), `npm run build` (PASS, Vite
v5.4.21, 84 modules transformed, built in 2.71s), `npx eslint .`
against the full project (PASS, 0 problems). `node_modules/`, `dist/`,
the `npm install`-generated `package-lock.json`, and the two
`tsconfig.*.tsbuildinfo` build caches were deleted after verification,
same as every prior frontend stage - none of those are meant to be
part of the committed project.

## Current Problem
None blocking. Stage 25's frontend implementation and its compile/
build/lint verification are both complete. Not yet done by anyone: a
real end-to-end run against a live backend - does the request actually
succeed; does the iframe preview render the report legibly; does
Download produce a valid, openable `.html` file; does "Generate
another" cleanly reset; does the error path render correctly for a
genuinely rejected upload. A compile/build/lint pass and the
source-level request/response contract check performed before writing
`api/report.ts` do not substitute for that.

## Files Involved
Stage 25 (this round, frontend only): 6 new files (`api/report.ts`,
`format.ts`, `pages/Reports.tsx`, `reports/ReportFileInput.tsx`,
`reports/ReportPreview.tsx`, `reports/ReportActions.tsx`), 4 modified
(`App.tsx` - renders `<Reports />` for the "reports" view;
`api/analyze.ts` - `toApiError` changed from private to exported,
reused by `api/report.ts`; `layout/Sidebar.tsx` - Reports flipped to
`available: true`; `pages/Analyze.tsx` - uses the new shared
`format.ts` instead of a private `formatFileSize` copy), 0 project
files deleted. Zero backend files modified - verified by diffing all
87 files under `backend/` against the Stage 24 snapshot. No API
contract change - the existing `POST /api/v1/analyze/report` route is
consumed exactly as built in Stage 15. Docs updated:
`PROJECT_STATE.md`, `DEVELOPMENT_LOG.md` (Stage 25 entry), this file,
`UI_UX_SPEC.md`.

## Files Involved (Stage 24, prior round)
3 new files (`session/types.ts`, `pages/Findings.tsx`,
`findings/AnalysisSourceList.tsx`), 6 modified (`App.tsx`,
`pages/Analyze.tsx`, `components/FindingCard.tsx`,
`findings/FindingsList.tsx`, `findings/formatting.ts`,
`layout/Sidebar.tsx`), 0 deleted. See DEVELOPMENT_LOG.md's Stage 24
entry for full detail.

## Files Involved (Stage 23, prior round)
2 new files (`design-system/icons/MenuIcon.tsx`, `CloseIcon.tsx`), 6
modified (`layout/Sidebar.tsx`, `layout/TopBar.tsx`,
`layout/AppShell.tsx`, `design-system/PageContainer.tsx`,
`components/FindingCard.tsx`, `pages/Analyze.tsx`), 0 deleted. See
DEVELOPMENT_LOG.md's Stage 23 entry for full detail.

## Files Involved (Stage 22, prior round)
6 new files (`findings/formatting.ts`, `FindingOverview.tsx`,
`CorrelationReasons.tsx`, `DetectionEvidence.tsx`,
`FindingContext.tsx`, `FindingDetails.tsx`), 3 modified
(`components/FindingCard.tsx`, `findings/DetectorFilter.tsx`,
`findings/types.ts`), 0 project files deleted. See
DEVELOPMENT_LOG.md's Stage 22 entry for full detail.

## Files Involved (Stage 21, prior round)
8 new files (`findings/types.ts`, `FindingsSummary.tsx`,
`FindingsToolbar.tsx`, `SeverityFilter.tsx`, `DetectorFilter.tsx`,
`SortControl.tsx`, `FindingsList.tsx`, `design-system/icons/
ChevronDownIcon.tsx`), 2 modified (`components/FindingCard.tsx`,
`pages/Analyze.tsx`), 0 deleted. See DEVELOPMENT_LOG.md's Stage 21
entry for full detail.

## Files Involved (Stage 20, prior round)
10 new files (`design-system/icons/types.ts`, `ProductMarkIcon.tsx`,
`OverviewIcon.tsx`, `AnalyzeIcon.tsx`, `FindingsIcon.tsx`,
`ReportsIcon.tsx`, `EvaluationIcon.tsx`, `UploadIcon.tsx`,
`AlertTriangleIcon.tsx`, `CheckCircleIcon.tsx`, plus
`public/favicon.svg`), 7 modified (`index.html`, `design-system/
Button.tsx`, `design-system/Alert.tsx`, `layout/Sidebar.tsx`,
`layout/TopBar.tsx`, `pages/Overview.tsx`, `pages/Analyze.tsx`), 0
deleted. See DEVELOPMENT_LOG.md's Stage 20 entry for full detail.

## Files Involved (Stage 19, prior round)
1 new file (`design-system/SectionHeader.tsx`), 9 modified
(`tailwind.config.js`, `index.css`, `design-system/Button.tsx`,
`design-system/StatusIndicator.tsx`, `design-system/EmptyState.tsx`,
`layout/Sidebar.tsx`, `layout/AppShell.tsx`, `pages/Overview.tsx`,
`pages/Analyze.tsx`, `components/FindingCard.tsx`), 0 deleted. See
DEVELOPMENT_LOG.md's Stage 19 entry for full detail.

## Files Involved (Stage 18, prior round)
13 new files (`api/client.ts`, `api/types.ts`, `api/analyze.ts`,
`design-system/SeverityBadge.tsx`, `EmptyState.tsx`, `Spinner.tsx`,
`Alert.tsx`, `components/FindingCard.tsx`, `layout/AppShell.tsx`,
`Sidebar.tsx`, `TopBar.tsx`, `pages/Overview.tsx`, `Analyze.tsx`,
`ComingSoon.tsx`), 3 modified (`api/health.ts`,
`design-system/PageContainer.tsx`, `App.tsx`), 1 deleted
(`pages/Dashboard.tsx`). See DEVELOPMENT_LOG.md's Stage 18 entry for
full detail.

## Files Involved (Stage 17, prior round)
`app/api/routes_analyze.py` (added `_sanitize_detector_errors()`),
`tests/test_api_analyze.py` (one new regression test). See
DEVELOPMENT_LOG.md's Stage 17 entry for full detail.

## Files Involved (Stage 16, prior round)
`app/evaluation/__init__.py`,
`app/evaluation/evaluation_model.py`, `app/evaluation/evaluator.py`,
`app/evaluation/labeled_cases.py`, `tests/test_evaluation_harness.py`
(all new). See DEVELOPMENT_LOG.md's Stage 16 entry for full detail,
including two real bugs found in the labeled corpus itself (not any
detector) while building it.

## Next Exact Task
1. `npx tsc -b`, `npm run build`, and `eslint` against the Stage 25
   code are now confirmed PASS - Claude-side execution, no longer
   outstanding.
2. Still worth doing: run the actual backend and frontend together
   and generate a real report - does the request succeed; does the
   sandboxed iframe preview render the report legibly; does Download
   produce a valid, openable `.html` file; does "Generate another"
   cleanly reset to a fresh file-selection state; does a deliberately
   invalid upload show the correct error message. None of this has
   been exercised at runtime by anyone yet.
3. Wait for the user's explicit go-ahead before starting the next
   stage - do not self-advance. No stage beyond 25 is documented
   anywhere in the project yet.
4. If a future build fails: paste the exact TypeScript/build error
   and diagnose from it - do not guess.

## Important Constraints
- Backend owns all security/business logic; frontend only renders.
- No Docker/Kubernetes/Redis/Kafka/Postgres/auth/cloud/ML/live-capture.
- **Offline-first, always**: no detector, no part of
  `app/correlation/`, no part of `app/api/`, no part of
  `app/reporting/`, and no part of `app/evaluation/`, ever performs an
  HTTP/DNS/external-reputation call.
- Internal naming: `attack`, not `attck`. UI always shows "MITRE ATT&CK".
- Every file must be complete — no TODOs/placeholders for in-scope work.
- Update PROJECT_STATE.md, DEVELOPMENT_LOG.md, and this file at the end
  of every stage.
- Only `app/ingestion/pcap_reader.py` and `app/normalization/service.py`
  import Scapy directly.
- Detectors never fabricate confidence/severity/ATT&CK mapping; every
  threshold is configuration-driven, never hardcoded inline. The
  reporting layer never claims confirmed compromise/malware/attacker
  identity.
- **New this stage**: `app/evaluation/` MEASURES detector behavior, it
  never CHANGES it - `evaluate_detectors()` must never mutate a
  detector, its config, or the registry it's given. Metrics with a
  zero denominator (e.g. a detector never exercised on an
  expected-positive case) MUST stay `None`, never become a fabricated
  `0.0` - this distinguishes "never tested" from "tested and failed"
  and is explicitly tested (`test_detector_with_no_relevant_cases_has_all_none_metrics`).
  The built-in labeled corpus (12 cases) is a harness sanity-check,
  NOT a claim of real-world-validated detector accuracy - never
  report `precision=1.0`/`recall=1.0` on this corpus as if it were a
  general correctness claim about any detector.
- **Gotcha worth remembering**: `ipaddress.ip_address(...).is_private`
  returns `True` for `203.0.113.0/24` (TEST-NET-3) - it is NOT a safe
  "looks public" test IP for anything that checks `is_private`
  (`suspicious_outbound` does). Use `93.184.216.34` or `8.8.8.8`
  instead for genuinely-public synthetic test data.
- This sandbox COULD execute pytest during the Stage 16 round - 500
  passed was an actual pytest run that round.
- **Stage 17 round**: this sandbox had NO PyPI/network access (`pip
  install` failed with no matching distribution found) - the Stage 17
  fix was verified only via `py_compile` and manual trace-through
  against the existing test suite, NOT by running pytest. Confirm via
  the user's local Windows run before treating it as fully verified.

## Do Not Restart
Continue from the existing implementation. Do not regenerate the
project from scratch, rename working files, or redesign the approved
architecture.