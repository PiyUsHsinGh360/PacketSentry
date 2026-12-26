import type { Finding } from "../api/types";

/**
 * Stage 24: one successful `POST /api/v1/analyze` call, kept in
 * memory for the lifetime of this browser tab only - conceptually
 * the master prompt's "AnalysisSessionRecord".
 *
 * `id` and `analyzedAt` are FRONTEND-LOCAL session metadata, not
 * backend-derived data: `AnalyzeResponse` carries neither an analysis
 * id nor a wall-clock timestamp (`Finding.observed_at_range` is
 * capture-relative packet time, never "when the user ran this"). Both
 * are generated the moment a response arrives and exist only to key
 * React lists and to label which analysis a finding came from - they
 * are never sent to, or expected from, the backend, and must never be
 * presented as something the backend reported.
 *
 * Only `findings` is kept from the full `AnalyzeResponse` - not
 * `statistics` or `detector_errors`, which the session-wide Findings
 * page never renders. This is a deliberate data-minimization choice
 * (see the Stage 24 prompt's Performance section): storing the whole
 * response for every analysis would duplicate data this feature
 * doesn't use.
 *
 * NOT persisted anywhere - no localStorage, no IndexedDB, no backend
 * call. Lives only in `App.tsx`'s React state. A page refresh, tab
 * close, or the app remounting all lose it. That is Stage 24's
 * deliberate scope limit, not an oversight - see
 * `docs/PROJECT_STATE.md`'s Stage 24 entry and `Findings.tsx`'s own
 * on-page copy, which says so plainly rather than implying
 * permanence.
 */
export interface SessionAnalysis {
  id: string;
  filename: string;
  /** ISO 8601, frontend wall-clock time the response was received. */
  analyzedAt: string;
  findings: Finding[];
}
