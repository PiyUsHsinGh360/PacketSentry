/**
 * Stage 26: pure presentation-formatting helpers for the evaluation
 * page. Mirrors `findings/formatting.ts`'s own rule - every function
 * here is a text transform of a real backend-provided value, never a
 * computed or invented interpretation.
 */

/**
 * `DetectorMetrics.precision`/`.recall`/`.f1` are `null` when the
 * backend's denominator is genuinely zero (see `api/types.ts`) - this
 * is a semantically distinct "undefined", not "zero performance".
 * Renders `null` as `"N/A"`, never `"0%"`, which would fabricate a
 * measurement that was never made.
 *
 * A defined metric is a 0-1 ratio; this only formats it as a percent
 * because `evaluator.py`'s own docstring/tests confirm `precision`/
 * `recall`/`f1` are plain ratios (`tp / (tp + fp)`, etc.) - never
 * already a percentage.
 */
export function formatMetric(value: number | null): string {
  if (value === null) return "N/A";
  return `${Math.round(value * 100)}%`;
}
