# PacketSentry — Current Project State

## Current Stage
Stage 30 — Premium SOC Workstation Density Pass. Frontend-only: a
density/composition pass on top of Stage 29's visual system - Overview
rebuilt as a real-data command center (session-derived stat tiles,
detection-coverage grid, session activity panel), tighter spacing
project-wide (`PageContainer`, `FindingsList`, `FindingCard`), a
compact `Card` padding variant, and richer per-finding metadata
(detector/timestamp) shown in the collapsed `FindingCard` row. All
data shown remains real - session stats are plain aggregates of the
same in-memory `sessionAnalyses` `Findings.tsx` already used. Zero
backend files modified. See "Stage 30 Verification" below.

## Stage 30 Summary
Overview (`pages/Overview.tsx`) was rebuilt from an explanatory
landing page into a dense command center: `App.tsx` now also passes
`sessionAnalyses` to it (read-only, same array `Findings.tsx` reads),
so the page can show a 6-tile real stat row (detector count, captures
analyzed, findings this session, critical/high this session, backend
status, processing location), a "Session activity" panel (the real
`FindingsSummary` severity breakdown + `AnalysisSourceList` reused
as-is, or an honest empty state when nothing has been analyzed yet),
and a denser 2-column "Detection coverage" grid. No new metric was
invented - every number is either a fixed product fact (6 detectors,
"Local" processing) or a plain aggregate (`.length`, a severity
filter) over data the app already had in memory.

Density changes: `PageContainer` widened to `max-w-7xl` and vertical
padding tightened; `Card` gained a `padding="sm"` variant for compact
tiles (used by Overview's two main panels and `FindingsSummary`,
default `p-6` unchanged for section/form-level cards); every page's
top-level `space-y-6` tightened to `space-y-5`; `FindingsList`'s
finding-to-finding gap tightened; `FindingCard`'s collapsed row now
also shows contributing detector(s) and the observed time range
(existing backend fields, previously only visible after expanding).

Design-system tokens/visual language from Stage 29 (atmosphere,
`accent-violet`, `PageHeader`, `StatChip`, severity rails) are
unchanged - Stage 30 is a composition/density pass on top of that
system, not a new one.

## Stage 29 Summary
A visual-system transformation, not a rewrite - every page's actual
data, filters, workflow, and security boundaries are unchanged; only
how the product looks changed. Modeled on a reference screenshot's
visual language (dark atmospheric background, layered translucent
panels, bold colored chips, premium sidebar/top bar) translated onto
PacketSentry's own real content - no fake metric, chart, or business
concept from the reference was copied over.

**Global visual foundation:**
- `tailwind.config.js`: added `accent.violet` (a restrained second
  accent hue), `surface.sunken` (a darker well tone for nested
  panels), `panel`/`panel-hover`/`glow-accent` box-shadows, `xl`
  border radius, and a slow `drift` keyframe.
- `index.css`: added `.app-atmosphere` (a fixed, `aria-hidden`,
  `pointer-events-none` background layer - layered violet/indigo/blue
  radial gradients plus a faint dot-mesh texture echoing the product's
  own network-graph mark, `motion-safe:animate-drift`-gated) and
  `.panel-inset` (the shared nested-panel treatment for evidence/
  correlation/technical-detail blocks).
- `AppShell.tsx`: renders `.app-atmosphere` at `z-0`, strictly behind
  every real panel (`z-10`+); `Sidebar.tsx` and `TopBar.tsx` are now
  translucent + `backdrop-blur` surfaces over it.

**Design system:**
- `Card.tsx`: layered/translucent surface, `shadow-panel`, `xl`
  radius, and an opt-in `interactive` prop (hover-lift, `motion-safe`-
  gated) for cards that represent one clickable unit.
- `Button.tsx`: primary gets a restrained `shadow-glow-accent` (the
  only place in the product a "glow" is used at all); secondary is now
  a translucent blurred surface.
- `Badge.tsx` / `SeverityBadge.tsx`: bolder, fuller pill treatment -
  same tone/severity color scales as before, never changed.
- New `design-system/PageHeader.tsx` (icon chip + eyebrow + title +
  description + action) and `design-system/StatChip.tsx` (a real-data
  stat display) - both now used by all five pages, consolidating what
  was five slightly-different ad hoc page-header blocks into one.
- `SectionHeader.tsx`: added an `xl` size for true page titles
  (via `PageHeader`), leaving `lg`/`sm` unchanged for existing callers.

**Pages, all real data/workflow untouched:**
- `Overview.tsx`: `PageHeader`, a workflow "rail" layout, a new honest
  "Detection coverage" panel listing the 6 real, always-present
  detectors (a fixed product fact, not a runtime metric), and a
  closing `StatChip` strip of real static facts (detector count,
  product-surface count, "Local" processing, "HTML" report format) -
  no fabricated count, percentage, or history anywhere on the page.
- `Analyze.tsx`: `PageHeader`; the dropzone is now a clear icon-in-
  circle focal point with distinct idle/selected states; results use
  `StatChip` for the four real backend-reported statistics.
- `Findings.tsx`: `PageHeader` with the existing "Generate a report"
  action now in its header action slot.
- `FindingsSummary.tsx` / `FindingsToolbar.tsx`: larger count
  typography, translucent panel treatment; `SeverityFilter.tsx` /
  `DetectorFilter.tsx` / `SortControl.tsx`: matching input styling.
- `components/FindingCard.tsx`: a severity-colored left rail (same
  `severity-*` tokens `SeverityBadge` already uses - decorative only,
  the text label is still always present), a chip-style priority
  score, and a visually distinct sunken background for the expanded
  investigation panel.
- `CorrelationReasons.tsx` / `DetectionEvidence.tsx`: switched their
  per-item boxes to the shared `.panel-inset` style.
- `Reports.tsx`: `PageHeader`; success state gets a checkmark chip +
  "HTML" badge; the report preview is now wrapped in a purely
  cosmetic "chrome" header (dot indicators + a caption noting it's
  sandboxed) built in `Reports.tsx` itself - `ReportPreview.tsx`'s
  `sandbox=""` iframe, blob-URL lifecycle, and all other security
  logic are byte-for-byte unchanged except one classname edit
  (`rounded` → `rounded-b-xl border-t-0`, purely cosmetic, to fit
  under the new chrome bar).
- `Evaluation.tsx`: `PageHeader`; `EvaluationContext.tsx` now renders
  its two real stats (`case_count`, `detector_metrics.length`) via the
  shared `StatChip` instead of a bespoke `dl`. `EvaluationResults.tsx`,
  `EvaluationMethodology.tsx`, `EvaluationLimitations.tsx` are
  unchanged - their existing `Card`/`Alert` usage already picks up the
  new visual system automatically.

## Stage 28 Summary
Frontend cohesion/polish only, per the Stage 28 master prompt's scope
rule — no detector, engine, correlation, scoring, ingestion,
normalization, feature-extraction, or report-generation logic was
touched, and no new dependency was added.

**Investigation workflow cohesion — closing the Analyze → Findings → Reports loop:**
- `pages/Analyze.tsx`: a successful analysis with at least one finding
  now shows a "View in Findings workspace" secondary action next to
  the existing "Analysis complete" badge. Calls a new optional
  `onNavigate` prop (mirrors the existing `onAnalysisComplete` prop's
  optionality) to switch the active nav view — pure navigation, no new
  data flow. Omitted when there are zero findings or when the caller
  doesn't supply `onNavigate`.
- `pages/Findings.tsx`: when session findings exist, a "Generate a
  report" action next to the page header navigates to Reports. This is
  a nav-only shortcut — it deliberately does not pass findings or the
  originally uploaded `File` into Reports, preserving Stage 25's
  intentional architectural isolation (Reports generates from its own
  freshly uploaded capture, by design; see `pages/Reports.tsx`).
- `App.tsx`: wires `Analyze`'s new `onNavigate` prop to the existing
  `setActiveView` lifted state — no new state, no context, no router.

**Overview — reflecting all five real product surfaces, not three:**
- `pages/Overview.tsx`: the workflow explainer previously stopped at
  "review findings" and never mentioned Reports or Evaluation — both
  real, non-"Soon" capabilities since Stage 25/26 — understating what
  the product already does. Added a fourth real workflow step
  ("Generate a report") plus a "Generate a report" secondary button
  alongside the existing "Analyze a capture" CTA. Added a separate
  "Engineering visibility" card linking to Evaluation, deliberately
  NOT presented as a fifth workflow step — Evaluation is detector QA
  evidence against a fixed labeled corpus, not something that happens
  per capture, and folding it into the numbered workflow would
  misrepresent it as one. No fabricated metric, count, or history was
  added anywhere on this page — the backend status card is unchanged.

**Dead-code removal:**
- `pages/ComingSoon.tsx` deleted. Proven unused (grep-verified: zero
  imports anywhere in `frontend/src`) — every one of the five nav
  destinations it was built to placeholder for (Findings: Stage 24,
  Reports: Stage 25, Evaluation: Stage 26) now has a real page, and
  `App.tsx` has rendered all five real components since Stage 26. Not
  a "shortened clean version" of anything — a whole, confirmed-dead
  file, removed and documented, per the project's file-management
  rules.
- `layout/Sidebar.tsx`: updated its own doc comment, which still
  described `ComingSoon.tsx` as in active use and implied Findings/
  Reports/Evaluation were still placeholders. No behavioral change —
  `NAV_ITEMS` was already `available: true` for all five items before
  this stage.

**Audited, deliberately left unchanged (already correct):**
- `design-system/` primitives (Button, Card, Badge, Alert, EmptyState,
  Spinner, StatusIndicator, SeverityBadge, SectionHeader,
  PageContainer, VisuallyHiddenStatus) — consistent spacing, focus
  treatment, semantic structure, and tone/severity color separation
  already hold project-wide; no duplicated pattern found to
  consolidate.
- `findings/` investigation workspace (`FindingsList`,
  `FindingsToolbar`, `FindingCard`, `FindingDetails`,
  `CorrelationReasons`, `DetectionEvidence`, `FindingContext`,
  `FindingOverview`) — already answers "what happened / how serious /
  why / what evidence / which detectors / what context" in a
  consistent, scannable order from Stage 21-22; no ATT&CK mapping,
  network graph, or timeline was added, matching this stage's explicit
  scope limit.
- `reports/ReportPreview.tsx`'s sandboxed-iframe security boundary —
  read, not modified. `blob:` object-URL lifecycle, `sandbox=""`, and
  the "never `dangerouslySetInnerHTML`" decision are all unchanged.
- `evaluation/` components — already read as engineering QA evidence
  (mandatory limitations `Alert`, plain-language methodology, no
  fabricated trend or history); no chart added, since the current
  dataset (a handful of detectors, no time series) doesn't genuinely
  support one.
- Long technical strings (filenames, hostnames, detector IDs, flow
  keys) — already wrap via `break-words`/`break-all`/`min-w-0`
  throughout; no destructive truncation found anywhere.
- Motion — already restrained and `motion-safe:`-gated; no animation
  added or changed.
- Security regression grep (`dangerouslySetInnerHTML`, `eval(`,
  `new Function(`, `localStorage`, `sessionStorage`) across
  `frontend/src` — zero live usages, only the existing doc-comments
  explaining why they're deliberately not used.

## Stage 30 Verification
- **Frontend `tsc -b` / `npm run build` / `eslint`: NOT AVAILABLE THIS
  SESSION.** Same root cause as Stage 28/29 - no network egress, `npm
  install` fails with `403`. As a best-effort static check (not a
  substitute), the standalone `typescript` compiler was run directly
  against a copy of `src/`. The only diagnostics produced were the
  same two pre-existing `@types/react`-absence artifacts already noted
  in Stage 29's verification (present identically on unedited files) -
  no new diagnostic of any kind from this stage's changes.
- **Backend `pytest`: NOT EXECUTED THIS SESSION**, same cause. Zero
  backend files modified this stage; Stage 27 baseline (508 passed, 1
  pre-existing unrelated failure) expected unchanged.
- Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT. Visual
  density/composition specifically has not been seen rendered by
  anything in this session.
- **Next immediate action for the user:** run the real toolchain
  locally and view the app in a browser before relying on this stage.

## Stage 29 Verification
- **Frontend `tsc -b` / `npm run build` / `eslint`: NOT AVAILABLE THIS
  SESSION.** Same root cause as Stage 28 - `npm install` fails with
  `403 Forbidden` against `registry.npmjs.org` (no network egress in
  this container, no vendored `node_modules`). As an additional,
  best-effort check (NOT a substitute for the real toolchain, and not
  claimed as one): the globally-available standalone `typescript`
  compiler was run directly against a copy of `src/` with a minimal
  loose config, to catch genuine syntax/type errors independent of
  missing `@types/react`. Every diagnostic produced was one of two
  categories, both confirmed to be pure artifacts of `@types/react`
  being absent (not real problems) and present identically on
  *unedited* Stage 28 files: "JSX tag requires react/jsx-runtime" and
  "Button's `children`/`className` not assignable" (because
  `ButtonHTMLAttributes` can't resolve without React's own type
  declarations). No other diagnostic of any kind was produced. This
  does not replace running the real project toolchain locally.
- **Backend `pytest`: NOT EXECUTED THIS SESSION**, same cause -
  `pip install -r requirements.txt` also fails (no PyPI access, no
  vendored virtualenv). Zero backend files were modified this stage,
  so there is no regression risk from Stage 29's changes; the Stage 27
  baseline (508 passed, 1 pre-existing unrelated failure) is expected
  unchanged.
- Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT.
- **Next immediate action for the user:** run `npm install && npm run
  build && npm run lint` and `pip install -r requirements.txt && python
  -m pytest` locally, and open the app in a real browser to confirm the
  visual result, before treating Stage 29 as fully verified.

## Stage 28 Verification
- **Frontend `tsc -b` / `npm run build` / `eslint`: NOT AVAILABLE THIS
  SESSION.** `npm install` failed with `403 Forbidden` against
  `registry.npmjs.org` — this environment has no network egress and
  no vendored `node_modules` was included in the Stage 27 snapshot, so
  the toolchain could not be installed. Every changed file was instead
  reviewed by hand for type correctness (prop shapes, imports, JSX)
  against the existing, already-passing Stage 27 codebase; no `any`,
  no new dependency, and no change to a type signature consumed
  outside the files listed above.
- **Backend `pytest`: NOT EXECUTED THIS SESSION**, for the same root
  cause — `pip install -r requirements.txt` also failed (no network to
  PyPI) and no vendored virtualenv was included. Zero backend files
  were modified this stage, so there is no regression risk introduced
  by Stage 28's changes; the Stage 27 baseline (508 passed, 1
  pre-existing, unrelated failure — see "Stage 27 Verification" below)
  is expected to be unchanged.
- Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT (unchanged
  from Stage 27 — no browser available here at all).
- **Next immediate action for the user:** run `npm install && npm run
  build && npm run lint` and `pip install -r requirements.txt && python
  -m pytest` locally to get real PASS/FAIL confirmation before treating
  this stage as fully verified. This stage's ZIP is a complete,
  hand-reviewed source snapshot, not a build-verified one.

## Stage 27 Summary
Frontend hardening only, per the Stage 27 master prompt's scope rule —
no detector, engine, correlation, scoring, ingestion, normalization,
feature-extraction, or report-generation logic was touched.

**Accessibility closure:**
- `layout/AppShell.tsx`: added a keyboard-only "Skip to main content"
  link (`sr-only` until focused) as the first DOM element, and gave
  `<main>` a stable `id="main-content"` + `tabIndex={-1}` skip target.
- `layout/Sidebar.tsx`: the off-canvas mobile drawer now moves focus to
  its own close button on open, restores focus to whatever triggered
  it on close, and traps Tab/Shift+Tab to its own focusable elements
  while open — all contained inside `Sidebar.tsx` itself, no new props
  on `AppShell`/`TopBar`. Escape-to-close (existing since Stage 23) is
  unchanged. All three behaviors are no-ops at `lg`+, where `open` can
  never become `true`.
- `design-system/VisuallyHiddenStatus.tsx` (new): a shared, persistent
  `role="status" aria-live="polite"` live region for the one class of
  transition the existing `Alert`(`role="alert"`)/`Spinner`
  (`role="status"`) pattern didn't cover — a successful async
  completion, once the spinner that announced "working…" has already
  unmounted. Wired into `Analyze.tsx` ("Analysis complete. N
  findings."), `Reports.tsx` ("Report generated."), and
  `Evaluation.tsx` ("Evaluation results loaded."). Error completion
  was already announced via the existing `Alert role="alert"` and is
  deliberately not duplicated.
- File inputs (`Analyze.tsx`'s inline dropzone, `reports/
  ReportFileInput.tsx`) gained `aria-label="Select a PCAP or PCAPNG
  capture file"` — previously an unlabeled, still-Tab-reachable
  `sr-only` input.
- Primary async-action buttons (`Analyze.tsx`'s "Analyze capture",
  `Reports.tsx`'s "Generate report") gained `aria-busy` reflecting
  `isSubmitting`/`isGenerating`.
- Audited: semantic landmarks (`header`/`nav aria-label="Primary"`/
  `main`), heading hierarchy, keyboard reachability of every
  interactive control, and color-plus-text status communication were
  all already correct from prior stages — no changes needed.

**Performance / large-result resilience:**
- `components/FindingCard.tsx` wrapped in `React.memo`. `FindingsList`
  creates a fresh filtered/sorted `Finding[]` reference on every
  filter/sort change; without `memo`, every visible card re-ran its
  render on any toolbar interaction even though its own `finding`/
  `sourceLabel` props were unchanged — for a realistic larger result
  set (dozens of findings) this is wasted work `memo`'s default
  shallow comparison removes for free.
- Audited and left unchanged: `FindingsList`'s existing `useMemo`-based
  filter/sort/derived-data already avoids recomputation on unrelated
  renders; long filenames/hostnames/detector IDs/evidence values
  already wrap safely (`break-words`/`break-all`) throughout the
  findings and evaluation views from prior stages; no virtualization
  was added — the current architecture and expected scale don't
  warrant it, per the master prompt's own guidance not to introduce it
  speculatively.

**Security preservation:** confirmed zero occurrences of
`dangerouslySetInnerHTML`, `eval`, `new Function`, or browser storage
APIs in `frontend/src` (grep-verified) beyond the existing doc-comment
mentions explaining why they are deliberately NOT used. The Stage 25
sandboxed `<iframe sandbox="">` report preview is unmodified.

**Dependency discipline:** zero new dependencies added.
`frontend/package.json` is unchanged.

## Stage 26 Summary
`GET /api/v1/evaluation` (`backend/app/api/routes_evaluation.py`, new)
calls `app.analysis.analyzer.build_default_registry()` +
`app.evaluation.labeled_cases.build_default_corpus()` +
`app.evaluation.evaluator.evaluate_detectors()` — the exact same
functions `test_evaluation_harness.py` already called — and returns
the resulting `EvaluationReport` as JSON. No metric is computed,
duplicated, or reinterpreted at the API layer. Registered in
`backend/app/main.py` alongside the existing `health`/`analyze`
routers. `backend/tests/test_api_evaluation.py` (new, 8 tests) verifies
the route is read-only, matches a direct harness call exactly,
preserves `null` (undefined) metrics as JSON `null` rather than `0`,
and never leaks filesystem paths or raw exception text.

Frontend: `api/evaluation.ts` (new) fetches the route, reusing
`api/analyze.ts`'s `toApiError`. `api/types.ts` gained
`DetectorMetrics`/`EvaluationReport`, derived directly from
`evaluation_model.py`. `pages/Evaluation.tsx` (new) replaces the
`ComingSoon` placeholder with a real, read-only page: an evaluation
context summary (case count / detector count, from the live response,
never hardcoded), a detector-results table (Precision/Recall/F1, with
an expandable per-detector TP/FP/FN/TN detail), a methodology section,
and a mandatory limitations statement — all built from
`frontend/src/evaluation/` domain components
(`EvaluationContext.tsx`, `EvaluationResults.tsx`,
`EvaluationMethodology.tsx`, `EvaluationLimitations.tsx`,
`formatting.ts`), reusing only existing design-system primitives
(`Card`, `SectionHeader`, `Alert`, `Spinner`, `EmptyState`, `Button`,
`ChevronDownIcon`). `null` metrics render as `"N/A"`, never `"0%"`
(`formatMetric` in `evaluation/formatting.ts`). No product-wide
accuracy score, no severity-color reuse for metrics, no new
dependency. `Sidebar.tsx`'s Evaluation nav item flipped from
`available: false` to `true` — the only line changed in that file.

## Current Status
Stage 25 turned the "Reports" nav item from a `ComingSoon` placeholder
into a real report-generation workflow consuming the existing
`POST /api/v1/analyze/report` endpoint (Stage 15) - a route this
stage did not modify, only inspected and consumed exactly as built.

- **Backend contract, confirmed by reading source before writing any
  frontend code** (`routes_analyze.py`, `test_api_report.py`): a
  single `multipart/form-data` field named `file` (identical to
  `/analyze`); success is `200` with `Content-Type: text/html` and NO
  `Content-Disposition` header - an inline, self-contained HTML
  document, never a PDF, with no filename or metadata supplied by the
  backend; errors are the identical `{ detail: { code, message } }`
  JSON shape as `/analyze`, since both routes share
  `_analyze_uploaded_file()`.
- **`api/report.ts`** (new): `generateReport(file): Promise<Blob>`.
  Reuses `analyze.ts`'s `toApiError` (now exported) rather than a
  second copy of error-response parsing - the two routes cannot
  silently drift on error handling. Returns the response as an opaque
  `Blob`, never parsed as text/JSON.
- **`pages/Reports.tsx`** (new): the generation state machine
  (idle/generating/success/error, mirroring `Analyze.tsx`'s own
  `NetworkError`/`ApiError`/unknown branching exactly). Unlike
  `Analyze.tsx` (whose input stays visible after a result so the next
  capture can be queued immediately), Reports deliberately replaces
  the generator with the generated report until "Generate another" is
  pressed - a report is a single artifact to review/download, not a
  running list. Report state is local to this component only - Stage
  24's `sessionAnalyses` is untouched and never receives a generated
  report.
- **`reports/ReportFileInput.tsx`** (new): select/replace/clear, its
  own component so it can be revised independently of generation/
  preview/download logic; not shared with `Analyze.tsx`'s dropzone
  (same `.pcap`/`.pcapng` contract, different action, no shared
  abstraction forced between two pages with no other reason to change
  together).
- **`reports/ReportPreview.tsx`** (new) - the security-critical piece:
  the generated HTML is rendered inside a sandboxed `<iframe
  sandbox="">` using a `blob:` object URL, NEVER via
  `dangerouslySetInnerHTML`. Even though the backend's Jinja2
  autoescaping means the HTML is not known to carry a working script
  payload today, several of its fields derive from attacker-
  influenced packet content (per `report_renderer.py`'s own security
  note), so this component treats it as untrusted regardless - a
  defense that doesn't depend on a second system's escaping never
  regressing. Empty `sandbox=""` blocks scripts, forms, same-origin
  access, top-navigation, and popups entirely; a `blob:` URL in a
  sandboxed frame additionally gets its own opaque origin. Object URL
  is created/revoked via `useEffect` (not `useMemo`, which isn't
  exactly-once under React 18 Strict Mode) - exactly one live per
  mounted preview, revoked on report replacement and on unmount.
- **`reports/ReportActions.tsx`** (new): Download (a short-lived
  object URL created and revoked entirely within the click handler -
  a different, simpler lifecycle than the preview's longer-lived one,
  since nothing here is stored in state) and Generate Another (resets
  `Reports.tsx`'s local state only). The download filename is
  frontend-derived (`<original-name>_report.html`) - the backend
  supplies none.
- **`format.ts`** (new): `formatFileSize`, extracted from a private
  copy that used to live only in `Analyze.tsx`, now shared with
  `ReportFileInput.tsx` rather than duplicated.
- **`api/analyze.ts`**: `toApiError` changed from a private to an
  exported function - the only change to this file, enabling reuse
  above.
- **`Sidebar.tsx`**: Reports flipped from `available: false` to
  `true` - the only line changed in this file this stage.

No backend file touched (verified by diffing all 87 files under
`backend/` against the Stage 24 snapshot - 0 differences); no new
dependency (`package.json` byte-identical to Stage 24); Stage 21/22/
23/24 functionality (filtering, sorting, the full investigation view,
the responsive drawer, session findings aggregation) is unmodified -
confirmed by diffing every file against the Stage 24 baseline and
finding exactly the files listed above changed. Full detail is in
DEVELOPMENT_LOG.md's Stage 25 entry.

**Scope limits, stated plainly (per the Stage 25 brief's own
requirements)**: no report history, no saved reports, no
localStorage/IndexedDB, no backend persistence. A generated report
exists only in `Reports.tsx`'s local state for as long as the
component stays mounted - navigating away and back starts fresh, the
same way `Analyze.tsx` already behaves for its own result.

For Stage 24's session findings workspace, Stage 23's responsive
hardening, Stage 22's investigation view, Stage 21's findings-
workspace, and the Stage 18-20 frontend-foundation work, see
DEVELOPMENT_LOG.md's respective entries - unchanged since, not
repeated here to avoid this file drifting out of sync with them.

## Test / Build Baseline
- **Frontend, Stage 25 code — CLAUDE-SIDE EXECUTION**: `npx tsc -b` →
  PASS (0 errors). `npm run build` → PASS (Vite v5.4.21, 84 modules
  transformed, built in 2.71s - up from Stage 24's 78, consistent
  with the 6 new files: `format.ts`, `api/report.ts`,
  `pages/Reports.tsx`, `reports/ReportFileInput.tsx`,
  `reports/ReportPreview.tsx`, `reports/ReportActions.tsx`). `npx
  eslint .` (full project) → 0 problems.
- **Backend — last known-good, USER-PROVIDED WINDOWS VERIFICATION,
  unchanged this stage**: `python -m pytest` → 501 passed / 0 failed.
  Not re-run this stage (backend untouched, so re-running was
  optional per the Stage 25 scope).
- **Source-level compatibility, verified by reading source (not by
  running both servers together)**: the frontend's request shape
  (`multipart/form-data`, field `file`), the backend's actual route
  (`POST /api/v1/analyze/report`), its actual success response
  (`200`, `text/html`, no `Content-Disposition`), and its actual error
  response (`{ detail: { code, message } }`) were all cross-checked
  directly against `routes_analyze.py`/`test_api_report.py` before
  `api/report.ts` was written. This is NOT the same as an end-to-end
  run - see the next point.
- Not yet done by anyone: running the actual backend + frontend
  together and generating a real report through the browser - does
  the request actually succeed against a live server; does the
  iframe preview actually render the report legibly; does Download
  actually produce a valid, openable HTML file; does a second
  "Generate another" cycle work correctly; does the error path
  display correctly for a real rejected upload. A compile/build/lint
  pass and a source-level contract check do not exercise any of that
  - see "Known Issues" below.



## Working Features
- `GET /api/health` backend endpoint
- `POST /api/v1/analyze` backend endpoint (Stage 14) - consumed by the
  frontend (Stage 18)
- `POST /api/v1/analyze/report` backend endpoint (Stage 15) - now
  consumed by the frontend (Stage 25)
- `GET /api/v1/evaluation` backend endpoint (Stage 26) - read-only
  adapter over the existing Stage 16 evaluation harness, consumed by
  the frontend Evaluation page (Stage 26)
- React application shell (`AppShell` = `Sidebar` + `TopBar` + content
  area) wired to `/api/health`, `/api/v1/analyze`, and
  `/api/v1/analyze/report`
- Frontend pages: Overview (backend status + entry point + real
  workflow explanation), Analyze (PCAP upload -> real findings,
  rendered through the Stage 21 findings workspace: summary, severity/
  detector filters, priority sort, expand/collapse -> a Stage 22
  evidence-investigation surface inside each expanded card: overview,
  correlation reasoning, per-detector observations, technical
  context/priority breakdown), Findings (Stage 24 - every finding
  from every analysis run this browser session, aggregated across
  multiple captures, same filtering/sorting/investigation surface as
  Analyze, each finding labeled with which capture it came from),
  Reports (Stage 25 - generate a self-contained HTML report for a
  capture via a sandboxed, non-executing preview and a download
  action), and honest "not yet available" placeholder for Evaluation
- Design system: `Card`, `Button`, `Badge`, `StatusIndicator`,
  `PageContainer` (Stage 1, now with responsive padding as of Stage
  23) plus `SeverityBadge`, `EmptyState`, `Spinner`, `Alert` (Stage
  18), `SectionHeader` (Stage 19), a 12-icon system under
  `design-system/icons/` (9 from Stage 20 + `ChevronDownIcon` from
  Stage 21 + `MenuIcon`/`CloseIcon` from Stage 23) + SVG favicon
  (Stage 20), and a findings-specific domain layer under `findings/`
  (Stage 21 controls + Stage 22 investigation components + Stage 24
  `AnalysisSourceList` + shared `formatting.ts`)
- Motion/focus foundation (Stage 19): named `duration-*` tokens, one
  `fade-in` page-transition keyframe (`AppShell`), global
  `prefers-reduced-motion` support, a shared `.focus-ring` utility on
  every interactive element - reused as-is by Stage 23's nav-drawer
  slide transition, no new motion primitive introduced
- Responsive navigation (Stage 23): `Sidebar` is a persistent static
  column at `lg`+ (unchanged from Stage 18-22) and an off-canvas
  drawer below `lg` (backdrop, Escape-to-close, closes on navigate),
  toggled from a new hamburger control in `TopBar`; zero new
  dependency, zero new breakpoint scale (existing Tailwind `sm`/`lg`)
- Session findings workspace (Stage 24): `App.tsx` holds
  `sessionAnalyses` (plain `useState`, in-memory only, no
  persistence); every successful `Analyze` result is appended and the
  `Findings` page aggregates them all through the existing
  `FindingsList`/`FindingCard`/`FindingDetails` stack, with a
  restrained per-finding source label and a per-analysis
  `AnalysisSourceList`. Refreshing the page clears it - by design,
  documented on the page itself.
- Reports experience (Stage 25): `pages/Reports.tsx` consumes
  `POST /api/v1/analyze/report`, generating a self-contained HTML
  report and rendering it in a `sandbox=""` iframe from a `blob:`
  object URL - never `dangerouslySetInnerHTML`. Download and
  "Generate another" round out the flow; report state is local to the
  page only, never added to Stage 24's session store.
- `app/ingestion/`, `app/normalization/`, `app/flows/`, `app/features/`,
  `app/detection/` (all 6 detectors), `app/correlation/`,
  `app/findings/`, `app/analysis/` — confirmed working, part of the
  443-passing Stage 13 baseline
- `app/api/routes_analyze.py`, `app/api/schemas.py`,
  `app/reporting/` — Stages 14/15, 486-passed baseline confirmed by
  the user locally
- `app/evaluation/` — Stage 16, now confirmed by the user's local
  Windows run (500 passed, 0 failed) in addition to the earlier
  sandbox run. Not exposed via API or any user-facing surface — an
  internal engineering/QA tool, run directly via pytest or standalone
  Python.
- `app/api/routes_analyze.py` — Stage 17 audit hardening: per-detector
  failure messages in `AnalyzeResponse.detector_errors` are now
  sanitized to a fixed, generic string before leaving the API
  boundary (previously the raw `str(exception)` was returned
  verbatim). `detector_id`/`error_type` are unchanged. See
  DEVELOPMENT_LOG.md's Stage 17 entry and `test_api_analyze.py::
  test_detector_error_message_is_sanitized_not_raw_exception_text`.

## Current Architecture
12-layer pipeline (see ARCHITECTURE.md), plus two sibling packages
that sit beside it rather than inside the ingestion→analysis chain:
`app/reporting/` (consumed by `app/api/`) and `app/evaluation/`
(consumed by nobody at runtime — a standalone developer tool that
consumes `app.detection` and `app.analysis.analyzer.build_default_registry()`
directly). Dependency direction confirmed by direct source inspection:
no lower layer imports `app.api`, `app.reporting`, or
`app.evaluation`. Findings persistence (a store), ATT&CK mapping,
Attack Progression/Story, PDF report generation, a larger/
real-world-derived evaluation corpus, and any real frontend consuming
either analyze endpoint are all still unimplemented future work.

## Current Stack
Python 3.11+, FastAPI, Pydantic, pytest, python-multipart, jinja2 —
React 18, TypeScript, Vite, Tailwind CSS — SQLite (not yet wired up)
— Scapy. No new dependency added this round.

## Important Decisions
See DECISION_LOG.md for the full list. Most relevant to Stage 16:
ADR-027 (why the harness sits beside, not inside, the core pipeline;
why metrics use `None` rather than fabricated `0.0` on a zero
denominator; why the built-in corpus is explicitly not a validation
claim; and the two real bugs found and fixed while building it).

## Known Issues
- Frontend has no automated test framework yet. Manual browser
  verification (does the investigation UI actually render correlation
  reasons/per-detector evidence/priority breakdown correctly, do the
  nested disclosure toggles work end-to-end, does the Stage 23 nav
  drawer open/close correctly at real narrow-viewport widths, does
  the Stage 24 Findings page actually accumulate analyses across
  multiple uploads without overwriting, does the Stage 25 report
  workflow actually generate/preview/download a real report against
  a live backend) has not been performed by either Claude or the user
  yet - only compile/build/lint (plus a source-level request/response
  contract check for Stage 25) were verified this stage (see
  "Test / Build Baseline" below).
- **Session findings are in-memory only, by design (Stage 24)**: no
  localStorage, IndexedDB, or backend persistence. A page refresh or
  tab close empties `sessionAnalyses` in `App.tsx` entirely. This is
  the stage's explicit scope limit, not a bug - see "Current Status"
  above and `Findings.tsx`'s own on-page copy.
- **Generated reports are transient, by design (Stage 25)**: a report
  lives only in `Reports.tsx`'s local component state. Navigating away
  from Reports, or refreshing the page, loses it - there is no report
  history, no saved-reports list, no persistence of any kind. This is
  the stage's explicit scope limit, not a bug.
- **Documented, accepted limitation**: the built-in 12-case labeled
  corpus (Stage 16) is a harness sanity-check, not a statistically
  rigorous or real-world-derived validation of detector accuracy.
- Same documented, accepted memory-scaling limitation from Stage 13
  still applies (`_analyze_normalized_results()` materializes the full
  packet list) — unchanged.
- Sorting is single-dimension (priority score only, either direction)
  by design - not a limitation so much as a deliberate Stage 21
  scoping decision, see DEVELOPMENT_LOG.md's Stage 21 entry.
- No timeline, network graph, or ATT&CK mapping - deliberately out of
  scope for Stage 22 (see its "Out of Scope" in DEVELOPMENT_LOG.md);
  `Finding.detections[]`/`correlation_reasons[]` themselves are now
  rendered, but not visualized as a graph or chronological timeline.

## Files Recently Changed
**Stage 27 (this round) - frontend only:**
New: `frontend/src/design-system/VisuallyHiddenStatus.tsx` (1 file).
Modified: `frontend/src/layout/AppShell.tsx` (skip link + main
landmark), `frontend/src/layout/Sidebar.tsx` (drawer focus management
+ trap), `frontend/src/pages/Analyze.tsx` (live-region announcement +
file input `aria-label` + button `aria-busy`),
`frontend/src/pages/Reports.tsx` (live-region announcement + button
`aria-busy`), `frontend/src/pages/Evaluation.tsx` (live-region
announcement), `frontend/src/reports/ReportFileInput.tsx` (file input
`aria-label`), `frontend/src/components/FindingCard.tsx` (`React.memo`)
(7 files). Zero backend files touched.

**Stage 26:**
New (backend): `backend/app/api/routes_evaluation.py`,
`backend/tests/test_api_evaluation.py` (2 files).
New (frontend): `frontend/src/api/evaluation.ts`,
`frontend/src/pages/Evaluation.tsx`,
`frontend/src/evaluation/EvaluationContext.tsx`,
`frontend/src/evaluation/EvaluationResults.tsx`,
`frontend/src/evaluation/EvaluationMethodology.tsx`,
`frontend/src/evaluation/EvaluationLimitations.tsx`,
`frontend/src/evaluation/formatting.ts` (7 files).
Modified: `backend/app/main.py` (registers the new evaluation router
- the only change), `frontend/src/api/types.ts` (added
`DetectorMetrics`/`EvaluationReport`, derived directly from
`evaluation_model.py` - no existing type changed), `frontend/src/
App.tsx` (renders `<Evaluation />` for the "evaluation" view instead
of `ComingSoon`), `frontend/src/layout/Sidebar.tsx` (Evaluation
flipped to `available: true` - the only line changed).
Deleted: none.
Backend diff confirmed against the Stage 25 snapshot: exactly 1 file
modified (`main.py`) + 2 files added, nothing else under `backend/`
touched - no detector, correlation, scoring, ingestion, normalization,
or evaluation-methodology file was changed. No new dependency in
either `requirements.txt` or `package.json`.

**Stage 25 (prior round, frontend only):**
New: `frontend/src/api/report.ts`, `frontend/src/format.ts`,
`frontend/src/pages/Reports.tsx`, `frontend/src/reports/
ReportFileInput.tsx`, `frontend/src/reports/ReportPreview.tsx`,
`frontend/src/reports/ReportActions.tsx` (6 files).
Modified: `frontend/src/App.tsx` (renders `<Reports />` for the
"reports" view instead of `ComingSoon`), `frontend/src/api/
analyze.ts` (`toApiError` changed from private to exported, reused by
`api/report.ts` - no other change), `frontend/src/layout/
Sidebar.tsx` (Reports flipped to `available: true` - the only line
changed), `frontend/src/pages/Analyze.tsx` (its private
`formatFileSize` removed in favor of the new shared
`frontend/src/format.ts` - no behavior change).
Deleted: none (the two `tsconfig.*.tsbuildinfo` build caches were
again removed post-verification, same as every prior stage).
Zero backend source files were modified this round (verified by
diffing all 87 files under `backend/` against the Stage 24 snapshot -
0 differences). No new dependency added - `package.json` byte-
identical to the Stage 24 state. No API contract change - Stage 25
consumes the existing, unmodified `POST /api/v1/analyze/report`
route exactly as built in Stage 15. Every Stage 21/22/23/24 file not
listed above (the filter/sort controls, the four Stage 22
investigation components, `AppShell`/`TopBar`/`PageContainer`,
`Findings.tsx`, `session/types.ts`, `findings/AnalysisSourceList.tsx`)
is untouched - confirmed by diffing the entire `frontend/src` tree
against the Stage 24 snapshot and finding exactly the files listed
above changed, nothing else.

**Stage 24 (prior round):**
New: `frontend/src/session/types.ts` (`SessionAnalysis`),
`frontend/src/pages/Findings.tsx`,
`frontend/src/findings/AnalysisSourceList.tsx` (3 files).
Modified: `frontend/src/App.tsx` (owns `sessionAnalyses` state, wires
`Analyze`'s callback and `Findings`'s props), `frontend/src/pages/
Analyze.tsx` (optional `onAnalysisComplete` prop, called only on a
successful result), `frontend/src/components/FindingCard.tsx`
(optional `sourceLabel` prop, purely additive), `frontend/src/
findings/FindingsList.tsx` (optional `getSourceLabel` prop, threaded
to each card - no filter/sort logic touched),
`frontend/src/findings/formatting.ts` (added `formatSessionTime`,
kept separate from `formatTimestamp`), `frontend/src/layout/
Sidebar.tsx` (Findings flipped from `available: false` to `true` -
the only line changed in this file).
Deleted: none (the two `tsconfig.*.tsbuildinfo` build caches were
again removed post-verification, same as every prior stage).
Zero backend source files were modified this round (verified by
diffing all 87 files under `backend/` against the Stage 23 snapshot -
0 differences). No new dependency added - `package.json` byte-
identical to the Stage 23 state. No API contract change - Stage 24 is
pure frontend state-lifting and a new page; `api/types.ts` was not
opened for editing. Every Stage 21/22/23 file not listed above (the
filter/sort controls, the four Stage 22 investigation components,
`AppShell`/`TopBar`/`PageContainer`, `Overview.tsx`) is untouched -
confirmed by diffing the entire `frontend/src` tree against the
Stage 23 snapshot and finding exactly the files listed above changed,
nothing else.

**Stage 23 (prior round):**
New: `frontend/src/design-system/icons/MenuIcon.tsx`,
`CloseIcon.tsx` (2 files).
Modified: `frontend/src/layout/Sidebar.tsx` (off-canvas drawer
behavior below `lg` - `open`/`onClose` props, backdrop, Escape-to-
close, unchanged persistent nav at `lg`+; exports `SIDEBAR_ID` for
`TopBar`'s `aria-controls`), `frontend/src/layout/TopBar.tsx` (new
hamburger toggle button, `navOpen`/`onToggleNav` props, tagline hides
below `sm`, `truncate`/`min-w-0` added), `frontend/src/layout/
AppShell.tsx` (owns the single `navOpen` boolean, closes the drawer
on navigation, `overflow-x-hidden` safety net),
`frontend/src/design-system/PageContainer.tsx` (responsive padding
below `sm`), `frontend/src/components/FindingCard.tsx` (collapsed
header wraps below `sm`), `frontend/src/pages/Analyze.tsx`
(`break-words` on the selected filename - fixes a real long-filename
overflow gap).
Deleted: none.
Zero backend source files were modified this round - see
DEVELOPMENT_LOG.md's Stage 23 entry for full detail.

**Stage 22 (prior round):**
New: `frontend/src/findings/formatting.ts`, `FindingOverview.tsx`,
`CorrelationReasons.tsx`, `DetectionEvidence.tsx`,
`FindingContext.tsx`, `FindingDetails.tsx` (5 components + 1 utility
file).
Modified: `frontend/src/components/FindingCard.tsx` (expanded body
now renders `<FindingDetails finding={finding} />` in place of the
Stage 21 inline dl/limitations block; collapse/expand mechanics
themselves unchanged), `frontend/src/findings/DetectorFilter.tsx`
(import path only — `formatDetectorId` moved from `types.ts` to the
new `formatting.ts`), `frontend/src/findings/types.ts`
(`formatDetectorId` removed, now lives in `formatting.ts` — this file
is types/constants only again).
Deleted: none (the two `tsconfig.*.tsbuildinfo` build caches were
again removed post-verification, same as Stage 21 — non-functional,
regenerated automatically).
Zero backend source files were modified this round (verified by
diffing all 87 files under `backend/` against the Stage 21 snapshot —
0 differences). No new dependency added — `package.json` byte-
identical to the Stage 21 state. No API contract change.

**Stage 21 (prior round):**
New: `frontend/src/findings/types.ts`, `FindingsSummary.tsx`,
`FindingsToolbar.tsx`, `SeverityFilter.tsx`, `DetectorFilter.tsx`,
`SortControl.tsx`, `FindingsList.tsx` (7 files), `frontend/src/
design-system/icons/ChevronDownIcon.tsx`.
Modified: `frontend/src/components/FindingCard.tsx` (added expand/
collapse state), `frontend/src/pages/Analyze.tsx` (renders
`<FindingsList findings={findings} />` in place of the flat map).
Deleted: none. See DEVELOPMENT_LOG.md's Stage 21 entry for full
detail.

**Stage 20 (earlier round):** 9-icon system + favicon + product
identity pass across Sidebar/TopBar/Alert/Overview/Analyze. See
DEVELOPMENT_LOG.md's Stage 20 entry for full detail.

**Stage 19 (prior round):**
New: `frontend/src/design-system/SectionHeader.tsx`.
Modified: `frontend/tailwind.config.js` (motion-duration tokens,
`fade-in` keyframe/animation), `frontend/src/index.css` (global
`prefers-reduced-motion` rule, `.focus-ring` utility class),
`frontend/src/design-system/Button.tsx` (`duration-base`,
`.focus-ring`), `frontend/src/design-system/StatusIndicator.tsx`
(`motion-safe:animate-pulse`), `frontend/src/design-system/
EmptyState.tsx` (title now uses `SectionHeader`), `frontend/src/
layout/Sidebar.tsx` (`duration-base`, `.focus-ring`),
`frontend/src/layout/AppShell.tsx` (keyed content wrapper +
`fade-in` page transition), `frontend/src/pages/Overview.tsx`
(CTA now uses the real `Button` component instead of duplicated
inline styling; heading now uses `SectionHeader`), `frontend/src/
pages/Analyze.tsx` (`duration-base`, `.focus-ring` on the file
input, heading now uses `SectionHeader`), `frontend/src/components/
FindingCard.tsx` (title now uses `SectionHeader`).
Deleted: none.
Zero backend source files were modified this round (verified by
diffing the entire `backend/` tree against the pre-Stage-18
snapshot — still only the two Stage 17 files differ, unchanged
since). No new dependency added — `package.json` byte-identical to
the Stage 18 state.

**Stage 18 (prior round):** see DEVELOPMENT_LOG.md's Stage 18 entry
for the full new/modified/deleted file list (API client, AppShell,
Overview/Analyze pages, etc.) — unchanged this round except as listed
above.

**Stage 16 (prior round):** `backend/app/evaluation/__init__.py`,
`evaluation_model.py`, `evaluator.py`, `labeled_cases.py`,
`backend/tests/test_evaluation_harness.py` — see DEVELOPMENT_LOG.md's
Stage 16 entry for full detail.

## Do Not Break
- Backend owns all security/business logic; frontend only renders API
  responses.
- Single source of truth for version/config: `backend/app/config.py`.
- No Docker/Kubernetes/Redis/Kafka/Postgres/auth/cloud/ML/live-capture
  — explicitly out of scope.
- **Offline-first guarantee**: the full pipeline through `app/api/`,
  `app/reporting/`, and `app/evaluation/` must work with zero
  network/internet access. Nothing in any of these performs an
  external lookup of any kind.
- Only `app/ingestion/pcap_reader.py` and `app/normalization/service.py`
  import Scapy directly. No Scapy anywhere in `app/detection/`,
  `app/correlation/`, `app/findings/`, `app/analysis/`, `app/api/`,
  `app/reporting/`, or `app/evaluation/`.
- `app/detection/` consumes `FeatureSet` only. No ATT&CK mapping, no
  severity, no risk scoring, no fabricated confidence at this layer.
- `app/analysis/` consumes only the public entry points of every lower
  layer. `app/api/routes_analyze.py` consumes only `analyze()`.
  `app/reporting/report_renderer.py` never fabricates a claim beyond
  what `AnalysisResult`/`Finding` already state and MUST keep Jinja2
  autoescaping enabled (several fields it renders originate from
  attacker-controlled packet content).
- `app/evaluation/evaluate_detectors()` MEASURES detector behavior, it
  never CHANGES it — must never mutate a detector, its config, or the
  registry it's given. Metrics with a zero denominator MUST stay
  `None`, never become a fabricated `0.0` — this distinguishes "never
  tested" from "tested and failed". The built-in labeled corpus is a
  harness sanity-check, not a validation claim — never report its
  results as general detector-accuracy validation.
- **Gotcha worth remembering for any future synthetic test data**:
  `ipaddress.ip_address(...).is_private` returns `True` for
  `203.0.113.0/24` (TEST-NET-3) — it is NOT a safe "looks public" test
  IP for anything that checks `is_private` (`suspicious_outbound`
  does). Use `93.184.216.34` or `8.8.8.8` instead.
- `PortScanDetector` (ADR-017), `DnsTunnelingDetector` (ADR-018),
  `BeaconingDetector` (ADR-019), `ArpSpoofingDetector` (ADR-020),
  `BruteForceDetector`/`SuspiciousOutboundDetector` (ADR-021),
  Evidence Correlation (ADR-022), Risk Scoring (ADR-023), Analysis
  Orchestration (ADR-024), API Boundary (ADR-025), Reporting/HTML
  (ADR-026), Detector Evaluation Harness (ADR-027) — see their
  respective entries in DETECTION_CATALOG.md/DECISION_LOG.md.

## Stage 27 Verification
- `npx tsc -b`: PASS.
- `npm run build` (`tsc -b && vite build`): PASS.
- `npm run lint` (ESLint): PASS, zero warnings/errors.
- Backend `pytest` (re-run unchanged; zero backend files edited this
  stage): **508 passed, 1 failed** — `backend/tests/
  test_report_renderer.py::test_untrusted_host_field_is_html_escaped`
  asserts a literal `"<script>"` substring exists somewhere in the
  rendered report HTML after an attacker-supplied `<script>` host is
  escaped; `report.html.j2` contains no `<script>` tag anywhere (grep-
  confirmed), so this assertion cannot pass against the current
  template regardless of environment. This predates Stage 27, is
  unrelated to any Stage 27 change, and was NOT touched — Stage 27's
  scope explicitly excludes report-generation logic and backend files
  in general. Flagged here as a genuine, pre-existing discrepancy from
  the "509 passed / 0 failed" Stage 26 baseline recorded above, for
  the user to decide how to handle (likely a stale/incorrect assertion
  in the test itself, not a rendering bug — the malicious payload IS
  correctly neutralized per the test's own first assertion).
- Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT. All Stage
  27 accessibility/interaction changes (skip link, drawer focus
  trap/restore, live-region announcements) were verified at the
  source/static level only — reviewed against WAI-ARIA authoring
  practices for their respective patterns, not exercised against a
  real browser or screen reader.

## Next Immediate Action
1. Investigate the `test_untrusted_host_field_is_html_escaped` failure
   above with the user directly - it is a test-code question outside
   Stage 27's frontend-only scope, not something to fix unilaterally.
2. Run the actual backend and frontend together and manually verify:
   the skip-link jumps focus to `#main-content`; the mobile nav
   drawer traps Tab, focuses its close button on open, and returns
   focus to the toggle on close; a screen reader announces "Analysis
   complete…" / "Report generated." / "Evaluation results loaded."
   at the right moments. None of this was exercised in a real browser
   this stage (see Verification above).
3. Wait for the user's explicit go-ahead before starting the next
   stage — not self-advancing. No stage beyond 27 is documented
   anywhere in the project yet.