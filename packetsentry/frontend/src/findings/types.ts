import type { Severity } from "../api/types";

/**
 * Stage 21 filter/sort value shapes, kept separate from `api/types.ts`
 * since these describe frontend-only view state, not anything the
 * backend returns.
 */

export type SeverityFilterValue = Severity | "ALL";

export type DetectorFilterValue = string | "ALL";

/**
 * `risk_score` ("Priority score") is the only numeric prioritization
 * field the backend exposes (see `api/types.ts`'s `RiskScoreBreakdown`
 * docstring) - deliberately the sole sort dimension here rather than
 * a second, redundant severity-based sort, since `risk_score` already
 * factors severity in on the backend (`risk_scorer.py`). "desc" is
 * the default: highest-priority findings first, matching Stage 21's
 * goal of helping an analyst spot what deserves attention first.
 */
export type SortOrder = "priority-desc" | "priority-asc";

/**
 * Fixed display order for severity, worst-to-best - used by the
 * severity filter dropdown and the summary breakdown so both always
 * present severities in the same, deliberate order rather than
 * whatever order they happen to appear in the findings array.
 */
export const SEVERITY_ORDER: Severity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "INFO",
];
