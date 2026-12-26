# PacketSentry — UI/UX Spec

Single source of truth for design decisions, so no session redesigns
the product inconsistently.

## Design goal
Premium + Minimal + Professional + Analytical + Fast + Clean.
Explicitly not: cyberpunk, neon, excessive gradients/glassmorphism,
giant glowing cards, unnecessary animation.

Stage 29 introduced one deliberate, restrained exception to
"no gradients": a dark atmospheric background (violet/indigo/blue
radial gradients, `.app-atmosphere` in `index.css`) and a single
violet-to-blue gradient reserved for the primary action button
(`Button`'s `primary` variant) and the sidebar's active-item rail.
Nothing else in the product uses a gradient - it stays a top-level
identity element and a "this is the one thing to click" affordance,
not a general styling tool. The goal above (premium, not neon) is
still the bar every Stage 29 change was held to.

## Tokens (`frontend/tailwind.config.js`)
- **Surface**: `surface` (page bg) → `surface-sunken` (Stage 29: a
  darker well for nested/inset content, e.g. the Analyze dropzone) →
  `surface-raised` (cards) → `surface-elevated` (hover) →
  `surface-border`. Dark theme uses layered near-black tones, not pure
  black, and not a naive inversion of a light theme. Cards
  (`Card.tsx`) are translucent (`bg-surface-raised/85`) with
  `backdrop-blur-sm` specifically so the Stage 29 atmosphere reads as
  depth behind them rather than being fully occluded.
- **Text**: `text-primary`, `text-secondary`, `text-muted`.
- **Accent**: `accent`/`accent-hover` (blue) plus, since Stage 29,
  `accent-violet` — a second, restrained accent hue used only for the
  atmosphere background, the primary-button gradient, and the
  sidebar's active-item rail/icon tint. Never used interchangeably
  with `accent` elsewhere; picking a spot for `accent-violet` is a
  deliberate identity choice, not a random color swap.
- **Severity** (reserved exclusively for finding severity, once
  findings exist): `severity-critical/high/medium/low/info`. Never
  reused for anything else in the UI, and never color-only — always
  paired with a text label (and, from the stage that introduces
  findings, an icon/shape). Stage 29 added a second, purely decorative
  use of the same scale: `FindingCard`'s and `FindingsSummary`'s
  colored left rail — same tokens, same rule (text label always
  present too).
- **State**: `state-success/warning/danger` — system/connectivity
  status only (e.g. backend connected/unavailable), distinct from
  finding severity.
- **Radius**: `sm` 4px, default 8px, `lg` 12px, `xl` 16px (Stage 29:
  used for `Card`, `PageHeader`'s icon chip, and other top-level
  panels; `lg` remains the default for nested/inner elements).
- **Shadow** (Stage 29): `shadow-panel`/`shadow-panel-hover` — a soft,
  dark elevation shadow used by every `Card`, never a colored glow.
  `shadow-glow-accent` — a restrained violet-tinted glow, reserved
  exclusively for `Button`'s `primary` variant. No other shadow token
  exists; nothing else in the product should introduce a new glow.
- **Fonts**: sans (Inter stack) for all UI copy; mono (JetBrains Mono
  stack) reserved for IPs, ports, hashes, technique IDs — never body
  text. Applied via the `.font-data` utility class.
- **Motion** (Stage 19, extended Stage 29): named durations, not raw
  milliseconds, so timing can be retuned project-wide from this one
  file — `duration-fast` (100ms), `duration-base` (150ms, the only one
  actually in use so far), `duration-slow` (250ms). Two keyframe/
  animation pairs exist: `fade-in` (the page-transition in
  `AppShell.tsx`, unchanged since Stage 19) and `drift` (Stage 29: an
  extremely slow, small-amplitude background-position drift for
  `.app-atmosphere` only, `motion-safe:`-gated). Deliberately not
  expanded further until a concrete future screen needs more.
- **Focus**: one shared `.focus-ring` utility class (`index.css`,
  `@layer components`) — `:focus-visible` only, `ring-2 ring-accent
  ring-offset-2 ring-offset-surface`. Applied explicitly to every
  interactive element (`Button`, `Sidebar` nav items, the file input
  in `Analyze`) rather than left to each browser's unstyled default.

## Components (`frontend/src/design-system/`)
- `Card` — base surface container.
- `Button` — primary / secondary variants; disabled state built in.
- `Badge` — small pill label, neutral/success/warning/danger tones
  (the `state-*` color scale — system/connectivity status only).
- `SeverityBadge` (Stage 18) — dedicated finding-severity indicator,
  uses the `severity-*` scale exclusively. Structurally separate from
  `Badge` so the two color systems can never collide in one component.
- `StatusIndicator` — dot + mandatory text label (never dot-only).
- `PageContainer` — consistent max-width/padding wrapper for page
  content; renders inside `AppShell`'s content area (Stage 18), not
  as a standalone top-level wrapper.
- `EmptyState` (Stage 18) — first-class empty/neutral state (no
  capture selected, no findings, feature not yet available). Never
  visually resembles an error.
- `Spinner` (Stage 18) — single indeterminate loading ring with a
  mandatory text label. No progress percentage is ever shown — the
  backend does not report real analysis progress.
- `Alert` (Stage 18) — block-level warning/danger message for errors
  that need more room than `Badge`'s inline pill (e.g. an API/network
  failure). Backend-derived text is always rendered as plain text via
  JSX interpolation, never as HTML.
- `SectionHeader` (Stage 19, extended Stage 29) — the page/section-
  heading typography pattern, consolidated after it was found
  copy-pasted verbatim across `Overview`, `Analyze`, and `FindingCard`
  (design audit, DEVELOPMENT_LOG.md's Stage 19 entry). `size="xl"`
  (true page title, used inside `PageHeader`), `size="lg"` (major
  section), or `size="sm"` (card/subsection); `as` decouples the
  visual size from the semantic element, so `EmptyState`'s title can
  reuse the `sm` style as a `<p>` rather than an out-of-place `<h3>`.
- `PageHeader` (Stage 29) — the one page-header layout used by all
  five top-level views: icon chip + uppercase eyebrow + `SectionHeader
  size="xl"` title + optional description + optional right-aligned
  action. Replaced five slightly different ad hoc header blocks with
  one shared component - a page-header change now only ever happens
  in this one file.
- `StatChip` (Stage 29) — a compact icon + value + label chip for a
  short horizontal strip of real facts (Analyze's post-analysis
  packet/flow/host/finding counts, Overview's static detector-coverage
  facts, Evaluation's case/detector counts). Every caller must pass an
  already-known real number or fixed product fact - this component
  enforces nothing itself; "no fabricated metric" is each page's own
  responsibility, same as before Stage 29.

## Icons (`frontend/src/design-system/icons/`, Stage 20 + 21 + 23)
Twelve hand-authored inline SVGs, deliberately not an icon-library
dependency: `ProductMarkIcon`, `OverviewIcon`, `AnalyzeIcon`,
`FindingsIcon`, `ReportsIcon`, `EvaluationIcon`, `UploadIcon`,
`AlertTriangleIcon`, `CheckCircleIcon` (Stage 20), `ChevronDownIcon`
(Stage 21), `MenuIcon`, `CloseIcon` (Stage 23). One shared `IconProps`
interface (`className` only) and one shared visual convention — 24x24
viewBox, `currentColor` stroke, 1.75 stroke-width — documented once in
`types.ts` rather than repeated per file, so retuning the shared
stroke weight or default size later touches one convention, not
twelve files. Every icon is `aria-hidden="true"` unconditionally: none
is ever the sole conveyor of information — each is always paired with
adjacent visible text or an accessible label on its parent control
(a nav label, an `Alert` title, badge text, a priority score, the
Stage 23 nav-toggle button's own `aria-label`) — verified by grep
across every usage site before this was finalized.

**Usage discipline**: icons exist only where they aid recognition or
scanning — the 5 sidebar nav items (one per `NavView`), the product
mark next to the wordmark in `TopBar`, the upload affordance in
`Analyze`'s dropzone and primary CTA, `Alert`'s leading
warning/danger glyph, the "Analysis complete" success badge, (Stage
21) `FindingCard`'s expand/collapse chevron, which rotates 180° to
double as the affordance's own state indicator rather than needing a
separate label, and (Stage 23) `MenuIcon`/`CloseIcon` on `TopBar`'s
below-`lg` nav-drawer toggle, which likewise swap to mirror the
drawer's own open/closed state rather than relying on the icon alone.
Deliberately NOT added: next to every piece of body text, inside
`Card`/`Badge`/`SeverityBadge` generically, in the Stage 21
filter/sort `<select>` controls (native selects already carry their
own platform affordance), or as decoration to fill empty space.
`ProductMarkIcon` (three connected nodes) was chosen specifically to
avoid the shield/lock/hacker-silhouette clichés this project's own
design direction rules out — an abstract, literal reference to network
structure, matching what PacketSentry actually analyzes, reused
identically for `public/favicon.svg` so the mark is consistent between
the browser tab and the app itself.

## Layout (`frontend/src/layout/`, Stage 18, responsive behavior Stage 23)
- `AppShell` — sidebar + top bar + scrollable content area. Every page
  renders inside it. Owns the single `navOpen` boolean the below-`lg`
  nav drawer needs (Stage 23) and closes it automatically on
  navigation; has no effect at `lg`+.
- `Sidebar` — 5 nav destinations (Overview, Analyze, Findings,
  Reports, Evaluation). All five have real pages as of Stage 26
  (Findings: Stage 24, Reports: Stage 25, Evaluation: Stage 26) — the
  Stage 18 `ComingSoon` placeholder they previously routed to was
  removed in Stage 28 once grep-confirmed unused. Navigation is plain
  lifted React state, not a URL router (no deep-linking requirement
  yet). At `lg`
  and above it is a persistent, always-visible, static column,
  pixel-identical to Stage 18-22. Below `lg` (Stage 23) it becomes an
  off-canvas drawer — `fixed` positioning, a CSS `transform` slide
  using the existing `duration-base` motion token, a click-to-close
  backdrop, an in-panel close button, and an `Escape` key handler —
  toggled from `TopBar`. No routing/animation library was introduced
  for this.
- `TopBar` — product identity + backend connection status. Wording is
  literal: `GET /api/health` proves the API process is reachable,
  nothing about the security engine's internal health beyond that —
  never worded as "Engine healthy." Stage 23 added the below-`lg`
  drawer-toggle button (`aria-expanded`, `aria-controls`, a
  state-appropriate `aria-label`) and hid the secondary tagline below
  `sm`; the product name and the backend status label/indicator never
  hide at any width.

## Responsive behavior (Stage 23)
Two intentional states, using Tailwind's existing default breakpoint
scale — no custom breakpoints were introduced:
- **`lg` and above** (persistent desktop layout): `Sidebar` is a
  static, always-visible 224px column; `TopBar`'s drawer-toggle button
  is hidden (`lg:hidden`) since there's nothing to toggle.
- **Below `lg`** (compact/tablet down through narrow/mobile):
  `Sidebar` becomes an off-canvas drawer, closed by default, opened
  via `TopBar`'s hamburger button.

Within both states, content-level responsiveness follows the same
principles established in Stage 21/22 and extended in Stage 23:
`min-w-0` + `break-words` on every technical value (detector ids, IPs,
hostnames, flow keys, packet indices, timestamps, error messages) so
long strings wrap instead of forcing horizontal overflow; `shrink-0`
on fixed-size elements (icons, badges, severity indicators) so they
never get crushed by a growing sibling; `flex-wrap` on control rows
(the findings toolbar, `FindingCard`'s collapsed header) so controls
move to a new line at narrow widths instead of overflowing a single
row. Truncation is used only where the full value is still reachable
elsewhere or is genuinely non-critical (the `TopBar` tagline) — never
on security-relevant evidence, which always wraps in full instead.

## Domain components (`frontend/src/components/`, Stage 18 + 21 + 22 + 23 + 24)
- `FindingCard` — the finding-rendering contract, extended in Stage 21
  with a collapsed/expanded state (local to each card, uncontrolled).
  Collapsed: `SeverityBadge`, title, category, priority score, and a
  single-line-clamped explanation. Expanded (click the card, a real
  `<button>` with `aria-expanded`/`aria-controls`): renders
  `FindingDetails` — see "Investigation view" below. `risk_score` is
  always labeled "Priority score," never "probability" or "% chance."
  `evidence_confidence` is rendered as plain text, deliberately not a
  colored badge, so it is never visually confused with severity.
  Stage 24 adds one optional `sourceLabel` prop — restrained muted
  text next to the category (e.g. "capture.pcap · 2:41 PM"), used only
  by the session-wide Findings page; omitted (and visually unchanged)
  on Analyze's own single-analysis rendering.

## Investigation view (`frontend/src/findings/`, Stage 22)
Everything a `FindingCard` shows once expanded, composed by
`FindingDetails` in the order the investigation flow follows — what
the finding is, why observations were grouped, what each detector
actually observed, then the deepest technical layer:
- `FindingOverview` — the Stage 18-21 summary (explanation, priority
  score, evidence confidence, detection count, detector list, primary
  host, limitations), plus `observed_at_range` (typed since Stage 18,
  rendered for the first time in Stage 22).
- `CorrelationReasons` — explains `Finding.correlation_reasons[]`
  using the backend's own three real correlation rules
  (`shared_flow_evidence`, `shared_packet_evidence`,
  `same_source_temporal_proximity` — confirmed by reading
  `app/correlation/correlator.py`, not assumed), each paired with the
  backend's own already-human-readable `detail` string. Renders
  nothing for a single, uncorrelated detection (`correlation_reasons
  === []` by construction) — that case's reasoning already lives in
  `FindingOverview`'s own `explanation`.
- `DetectionEvidence` — one card per `Finding.detections[]` entry.
  Always visible: detector, observed time, explanation, affected
  host(s). Behind each item's own "Technical detail" toggle (only
  rendered when there's something behind it): flow keys, packet
  indices, and `observed_metrics`/`triggering_conditions` as a real
  key/value list — never a raw JSON dump.
- `FindingContext` — the deepest layer, behind one further toggle: the
  full `risk_score_breakdown` (every component that summed to the
  priority score, so it's auditable rather than a black box) plus
  finding-level aggregated evidence (the union of hosts/flow keys/
  packet indices across all contributing detections, distinct from
  each detection's own individual evidence). Nothing here is truncated
  — long lists wrap (`break-words`) instead of losing an identifier.
- `formatting.ts` — every presentation transform the above need
  (timestamp formatting, snake_case de-slugification, free-form metric
  values), written once so no component duplicates the same logic.

Disclosure depth is capped at three levels, never nested deeper:
`FindingCard`'s own collapse/expand; `FindingDetails`' always-visible
overview/correlation/per-detection-summary content; and exactly two
kinds of toggle — a detection's own "Technical detail," and the
finding-level "Technical context & priority breakdown" — neither
nested inside the other.

## Findings workspace (`frontend/src/findings/`, Stage 21)
- `FindingsList` — orchestrator; owns severity/detector filter state
  and sort order, derives the visible/sorted findings, and picks
  between three renderings: the plain "no findings detected"
  `EmptyState` (zero findings from the analysis itself), a distinct
  "no findings match the current filters" `EmptyState` with a clear-
  filters action (findings exist but the active filters matched
  none), or `FindingsSummary` + `FindingsToolbar` + the finding list.
  These two empty states are never conflated — see "Not yet decided"
  below for what Stage 21 deliberately did not build.
- `FindingsSummary` — total count plus a per-severity breakdown (only
  severities actually present), computed directly from the real
  `findings` array. No fabricated metric of any kind.
- `FindingsToolbar` — fully controlled composition of `SeverityFilter`,
  `DetectorFilter`, `SortControl`, a live result-count string ("Showing
  4 of 12 findings"), and a "Clear filters" button shown only when a
  filter is active. Wraps onto a second row (`flex-wrap`) at narrow
  widths.
- `SeverityFilter` / `DetectorFilter` — native `<select>` controls
  (accessible for free, zero new dependency). Options are built from
  what's actually present in the current findings, never a fixed
  catalog; `DetectorFilter` renders nothing when 0 or 1 distinct
  detector is present in the result set.
- `SortControl` — one dimension only: priority score (`risk_score`),
  high↔low. Deliberately not a multi-field sort menu — `risk_score` is
  the only field the backend positions as a prioritization signal
  (see `app/findings/risk_scorer.py`'s module docstring), so a second
  sort dimension would be redundant with it, not additive.

Pages compose these; no page defines its own one-off card/button/badge/
filter/sort styling.

## Session findings workspace (`frontend/src/pages/Findings.tsx`, `frontend/src/session/`, `frontend/src/findings/AnalysisSourceList.tsx` — Stage 24)
Turns the Findings nav item from a Stage 18-23 `ComingSoon`
placeholder into a real workspace, aggregating findings across every
analysis run during the current browser tab — reusing, not
duplicating, the "Findings workspace" and "Investigation view"
components documented above.

- `session/types.ts` — `SessionAnalysis { id, filename, analyzedAt,
  findings }`. `id`/`analyzedAt` are FRONTEND-LOCAL session metadata
  (the backend returns neither), documented explicitly as such so a
  future reader never mistakes them for backend intelligence. Only
  `findings` is retained from the full `AnalyzeResponse` — a
  deliberate data-minimization choice, not an oversight.
- `App.tsx` owns `sessionAnalyses: SessionAnalysis[]` via plain
  `useState`, prepending on each successful analysis
  (most-recent-first) — the smallest state-sharing mechanism between
  `Analyze` and `Findings`, their nearest common parent. No Context,
  no state-management library, no persistence of any kind: a page
  refresh empties it, by design.
- `Findings.tsx` flattens every session analysis's findings into one
  array plus a finding-id → source-label lookup, then renders the
  exact same `FindingsList` `Analyze.tsx` uses — filtering, sorting,
  and the "filter matched nothing" empty state are Stage 21's,
  completely unmodified. Four states in total: no analyses yet
  (`EmptyState` + a "Go to Analyze" CTA); analyses exist but their
  combined findings are empty (a dedicated, session-aware `EmptyState`
  — deliberately not Stage 21's own single-capture wording, which
  would misrepresent a multi-analysis session); findings exist (the
  full workspace); a filter matches none (unchanged Stage 21
  behavior).
- `findings/AnalysisSourceList.tsx` — one restrained, neutral-tone
  `Badge` per session analysis (filename, time, finding count). Kept
  in its own file so "which capture contributed what" stays
  independently editable from the findings list/controls around it.
- Source context on each finding itself is a plain muted text
  annotation on `FindingCard` (see "Domain components" above) — never
  a colored badge, so provenance metadata never competes visually
  with severity or priority.

No new visual language was introduced: every element here is an
existing `Card`/`Badge`/`EmptyState`/`SectionHeader`/`Button` composed
the same way the rest of the app already composes them.

## Reports experience (`frontend/src/pages/Reports.tsx`, `frontend/src/reports/`, `frontend/src/api/report.ts` — Stage 25)
Turns the Reports nav item from a Stage 18-24 `ComingSoon` placeholder
into a real generate → preview → download workflow consuming the
existing `POST /api/v1/analyze/report` endpoint (Stage 15, backend
untouched).

- `api/report.ts` — `generateReport(file): Promise<Blob>`. Same
  request contract as `analyzeCapture` (one `multipart/form-data`
  field, `file`) and the same error contract, reusing `analyze.ts`'s
  `toApiError` rather than a second copy. The response is treated as
  an opaque `Blob`: the backend returns `Content-Type: text/html` with
  no `Content-Disposition` header and no filename of its own — this is
  a static, self-contained HTML document, never a PDF, and the
  frontend never claims otherwise.
- `pages/Reports.tsx` — the generation state machine (idle/generating/
  success/error), branching on `NetworkError`/`ApiError`/unknown
  exactly like `Analyze.tsx`. One deliberate difference from Analyze's
  own pattern: the file-input panel is replaced by the generated
  report until "Generate another" is pressed, rather than staying
  visible alongside a result — a report is a single artifact to
  review/download, not a running list the way findings are. Report
  state is local to this page only; it is never added to Stage 24's
  `sessionAnalyses` store.
- `reports/ReportFileInput.tsx` — select/drag-drop/replace/clear, kept
  as its own component (not shared with `Analyze.tsx`'s dropzone,
  which predates it and serves a different action) so it can be
  revised independently. Disabled entirely while a report is
  generating.
- `reports/ReportPreview.tsx` — **the security-critical piece.** The
  generated HTML is rendered in an `<iframe sandbox="">` sourced from a
  `blob:` object URL — `dangerouslySetInnerHTML` is deliberately never
  used, even though the backend's Jinja2 autoescaping means the HTML
  isn't known to carry a working script payload today; several
  rendered fields derive from attacker-influenced packet content (per
  `report_renderer.py`'s own security note), so this component treats
  the HTML as untrusted regardless. An empty `sandbox` attribute blocks
  scripts, forms, same-origin access, top-navigation, and popups
  entirely; a `blob:` URL in a sandboxed frame additionally carries its
  own opaque origin. The object URL is created and revoked via
  `useEffect` (not `useMemo`, which is not exactly-once under React 18
  Strict Mode) — exactly one live object URL per mounted preview,
  revoked on report replacement and on unmount.
- `reports/ReportActions.tsx` — Download (a short-lived object URL
  created and revoked entirely inside the click handler — a distinct,
  simpler lifecycle from the preview's longer-lived one, since nothing
  here is stored in state) and Generate Another (resets local state
  only). The download filename (`<original-name>_report.html`) is
  frontend-derived, since the backend supplies none.
- `format.ts` — `formatFileSize`, extracted from what was previously a
  private copy inside `Analyze.tsx`, now shared with
  `ReportFileInput.tsx` rather than duplicated.

Generation uses a single indeterminate `Spinner`, exactly like
`Analyze.tsx` — the backend reports no generation progress, so none is
fabricated (no percentages, no "processing packet N/M," no fake ETA).
No report history, saved-reports list, or persistence of any kind
exists — a generated report lives only as long as `Reports.tsx` stays
mounted, the same transience `Analyze.tsx`'s own result already has.

## Interaction rules
- No animation beyond simple, purposeful transitions (e.g. color
  transitions on hover/disabled state, using the named `duration-*`
  tokens above rather than a raw millisecond value). `Spinner`'s
  rotation and `StatusIndicator`'s loading-state pulse are the two
  continuous exceptions — both exist to communicate "working," not
  for decoration, and both stop entirely under reduced motion (the
  pulse via `motion-safe:`; `Spinner`'s CSS `animate-spin` is caught
  by the global reduced-motion rule below).
- Page navigation gets one small, deliberate cue (Stage 19): the
  content area fades/shifts in by 2px over ~150ms on every view
  change (`AppShell`'s `fade-in`, gated behind `motion-safe:`) —
  distinguishing "you moved somewhere new" from an instant, jarring
  swap, without being a decorative effect in its own right.
- `prefers-reduced-motion: reduce` is honored globally (`index.css`)
  — a single project-wide rule collapses all animation/transition
  durations to near-zero, so a future component that adds motion is
  covered automatically without a per-component opt-in.
- Every async UI state (loading / success / error / empty) must be
  explicitly designed, not left to a blank screen — established in
  Stage 1's Dashboard and followed by every later page, including
  Stage 18's `Analyze` (idle / submitting / success / error, all
  explicit). The Stage 18 `ComingSoon` placeholder (an honest empty
  state for a nav destination with no real page yet) was removed in
  Stage 28 once every nav destination had a real implementation and
  it was grep-confirmed unused; the pattern it modeled — an explicit,
  non-blank state for anything not yet available — still applies to
  any future nav item that genuinely has no page yet.
- Primary user flow, current state (Stage 28): select capture →
  Analyze → indeterminate loading → findings workspace (summary,
  filter/sort, expand any finding) → investigation view (why it was
  detected, what each detector observed, technical context on
  request) → optionally, "View in Findings workspace" (Stage 28) or
  "Generate a report" (Stage 25/28) to continue investigating or
  produce a shareable document. Overview (rebuilt Stage 30) is a
  command-center landing page: a 6-tile real stat row (built-in
  detector count, this-session capture/finding/critical-high counts,
  live backend status, processing location), a "Session activity"
  panel showing the real severity breakdown and source list for
  whatever has been analyzed this browser session (an honest empty
  state before anything has), and a "Detection coverage" grid of the
  6 real detector names — plus a separate, non-workflow "Engineering
  visibility" entry point to Evaluation. Every value shown is a fixed
  product fact or a plain aggregate of data the app already holds in
  memory (`App.tsx`'s `sessionAnalyses`) — no metric, chart, or
  history invented. Future stages: → attack story → ATT&CK mapping →
  related flows.

## Accessibility
- Every icon (Stage 20-21) is `aria-hidden="true"` unconditionally —
  each one is always paired with adjacent visible text, so none is
  ever the sole conveyor of information a screen reader would miss.
- Stage 21's filter/sort controls are native `<label>`+`<select>`
  pairs (`htmlFor`/`id`) rather than a custom listbox — correct
  accessible name and full keyboard support without reimplementing
  either. `FindingCard`'s expand/collapse is a real `<button>` with
  `aria-expanded` reflecting current state and `aria-controls`
  pointing at the expanded detail region's `useId()`-generated id.
  The findings-workspace result count carries `aria-live="polite"` so
  a screen-reader user hears the updated count after changing a
  filter.
- Stage 22's two nested disclosure levels (each detection's
  "Technical detail" toggle; the finding-level "Technical context &
  priority breakdown" toggle) follow the identical pattern — real
  `<button>`, `aria-expanded`, `aria-controls` pointing at a
  `useId()`-generated id. Neither toggle renders when it would have
  nothing to disclose, rather than exposing a dead-end control.
- Severity/status is never color-only.
- Sufficient contrast between text tiers and the dark surface scale
  (checked qualitatively at build time in this stage; a formal
  contrast audit happens in the Stage 17 quality gate — this note
  refers to the ORIGINAL Stage 17 UI/UX quality gate on the roadmap,
  not backend Stage 17, which audited the backend only).
- Semantic HTML elements (`header`, `main`, `nav`, `button`) used
  throughout; `Sidebar`'s nav items are real `<button>` elements with
  `aria-current="page"` on the active one, not styled `<div>`s.
- Every interactive element carries a deliberate, on-brand
  `:focus-visible` treatment (Stage 19's `.focus-ring` utility) rather
  than relying on each browser's unstyled default outline — applied
  to `Button`, `Sidebar` nav items, and the file input in `Analyze`.
  It only triggers on keyboard/programmatic focus, never on a mouse
  click, so it doesn't add visual noise to pointer interaction.
- **Stage 27 accessibility closure:**
  - A `sr-only`-until-focused "Skip to main content" link is the first
    element in the DOM (`AppShell.tsx`), targeting a stable
    `#main-content` (`tabIndex={-1}`) on `<main>` — lets a keyboard
    user bypass the top bar and nav in one Tab + Enter.
  - The below-`lg` off-canvas nav drawer (`Sidebar.tsx`) manages its
    own focus: moves focus to its close button on open, restores it to
    the triggering element on close, and traps Tab/Shift+Tab to its
    own focusable elements while open — all a no-op at `lg`+, where
    the drawer can never open. No focus-trap dependency added (see
    ADR-029).
  - `design-system/VisuallyHiddenStatus.tsx` is a shared,
    always-mounted `role="status" aria-live="polite"` region used by
    `Analyze`/`Reports`/`Evaluation` to announce successful async
    completion — the one transition gap left by `Alert`'s assertive
    `role="alert"` (errors) and `Spinner`'s `role="status"` (which
    unmounts on completion). See ADR-030.
  - Both PCAP file inputs carry an explicit `aria-label` (previously
    an unlabeled but still keyboard-Tab-reachable `sr-only <input>`).

## Not yet decided
- Light theme palette (dark is primary; light mode is deferred until
  more of the UI exists to validate it against).
- Full component set for ATT&CK/timeline/graph views — Stage 21 built
  the findings-management layer, Stage 22 built the per-finding
  evidence/investigation layer (`FindingDetails` and its children);
  attack timeline, network graph, and ATT&CK mapping are added when
  those stages are implemented.
- Dedicated responsive/narrow-viewport hardening pass — Stage 21's
  toolbar and Stage 22's investigation UI both wrap reasonably at
  narrow widths, but a full audit (sidebar collapse behavior,
  systematic breakpoint review) is separate future work, not covered
  by either stage.
- URL routing — Stage 18 deliberately used plain lifted React state
  for navigation instead of a router; introduce one only when
  deep-linking becomes a real requirement.