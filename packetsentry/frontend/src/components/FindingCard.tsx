import { memo, useId, useState } from "react";
import type { Finding } from "../api/types";
import { Card } from "../design-system/Card";
import { SeverityBadge } from "../design-system/SeverityBadge";
import { SectionHeader } from "../design-system/SectionHeader";
import { ChevronDownIcon } from "../design-system/icons/ChevronDownIcon";
import { FindingDetails } from "../findings/FindingDetails";
import { formatDetectorId, formatObservedAtRange } from "../findings/formatting";

interface FindingCardProps {
  finding: Finding;
  /** Uncontrolled by default (each card manages its own expansion) - only pass this to start a card open, e.g. when there's exactly one finding. */
  defaultExpanded?: boolean;
  /**
   * Stage 24: restrained source-analysis context (e.g.
   * "capture.pcap · 2:41 PM") shown only when the caller passes one -
   * the session-wide `Findings` page does, so a finding's origin is
   * never ambiguous once findings from multiple captures are mixed
   * together; `Analyze.tsx`'s single-analysis rendering passes
   * nothing and is visually unchanged. Plain text, not a link -
   * Stage 24 has no per-analysis detail view to link to.
   */
  sourceLabel?: string;
}

/**
 * Stage 18's finding rendering contract. Stage 21 added the
 * collapsed/expanded state itself, so a findings list of realistic
 * size (a dozen-plus findings) stays scannable instead of rendering
 * every finding's full detail at once. Stage 22 replaced the
 * expanded body's inline markup with `FindingDetails` - a full
 * evidence/investigation surface (overview, correlation reasoning,
 * per-detector observations, technical context) - without changing
 * anything about this component's own collapse/expand mechanics.
 * Every field ultimately rendered is read directly from the
 * backend's `Finding` object; nothing is computed, reworded into a
 * stronger claim, or invented (see `FindingDetails` and its child
 * components for the honesty notes specific to each evidence field).
 *
 * Expansion is local, uncontrolled state - each card owns whether
 * it's open, independent of every other card and of any
 * filter/sort/reset action in the parent `FindingsList`. There is no
 * product requirement yet for "expand all" or for the parent to
 * observe an individual card's open state, so lifting this into
 * `FindingsList` would only add coupling without a real need (see
 * `docs/DEVELOPMENT_LOG.md`'s Stage 21 entry).
 *
 * Honesty notes (see `docs/UI_UX_SPEC.md` and `api/types.ts`):
 * - `risk_score` is labeled "Priority score", never "probability" or
 *   "% chance" - it is a deterministic heuristic prioritization
 *   value, not a likelihood.
 * - `evidence_confidence` describes how direct/corroborated the
 *   evidence is, not how likely the activity is malicious - labeled
 *   accordingly, and deliberately rendered as plain text rather than
 *   a colored badge so it's never visually confused with severity
 *   (severity colors are reserved exclusively for `severity`).
 *
 * Stage 23: the collapsed header row wraps (`flex-wrap`, `sm:flex-nowrap`)
 * below the `sm` breakpoint so the severity badge/title and the
 * priority score/chevron never get crushed into one cramped row at
 * narrow widths - they simply move to a second line, still right-
 * aligned via `ml-auto`. Single-row layout is unchanged from Stage
 * 21/22 at `sm` and above.
 *
 * Stage 24: optional `sourceLabel`, rendered in restrained muted text
 * next to the category - deliberately not a colored badge, so it
 * never competes visually with severity or priority. Purely
 * additive: omitted entirely by every caller before Stage 24.
 *
 * Stage 30: the collapsed metadata line also shows contributing
 * detector(s) (`detector_ids`, de-slugified via `formatDetectorId`,
 * collapsed to a plain count above one) and the observed time range
 * (`formatObservedAtRange`) - both already-computed backend fields
 * that were previously only visible after expanding a card. Purely a
 * density/scannability improvement; no new data, no change to what
 * `FindingDetails` shows once expanded.
 *
 * Stage 27: wrapped in `memo`. `FindingsList` recomputes its filtered/
 * sorted array (a fresh `Finding[]` reference) on every filter/sort
 * change, but the individual `Finding` objects inside it and each
 * card's `sourceLabel` string are unchanged - for a realistic larger
 * result set (dozens of findings), without `memo` every visible card
 * would still re-run its own render on any toolbar interaction even
 * though none of its own props changed. `memo`'s default shallow
 * comparison is sufficient here since `finding` is never mutated in
 * place (see `FindingsList`'s own docstring) and `sourceLabel` is a
 * plain string.
 */
/**
 * Stage 29: maps each `Severity` to a `border-l-*` utility for the
 * card's left accent rail - purely decorative, using the exact same
 * `severity-*` token scale `SeverityBadge` already uses (never a new
 * color), so a long scrollable list of cards is scannable by color
 * from the left edge alone, with the text label always still present
 * inside (never color-only - see `SeverityBadge`'s own honesty note).
 */
const SEVERITY_RAIL: Record<Finding["severity"], string> = {
  CRITICAL: "border-l-severity-critical",
  HIGH: "border-l-severity-high",
  MEDIUM: "border-l-severity-medium",
  LOW: "border-l-severity-low",
  INFO: "border-l-severity-info",
};

/**
 * Stage 30: the priority-bar fill color for each severity - a
 * separate literal map from `SEVERITY_RAIL` above (not a runtime
 * `.replace("border-l-", "bg-")` on it) because Tailwind's JIT
 * compiler only generates a utility class that appears as a literal
 * substring somewhere in the scanned source; a class name assembled
 * at runtime via string manipulation would silently produce no CSS.
 */
const SEVERITY_BG: Record<Finding["severity"], string> = {
  CRITICAL: "bg-severity-critical",
  HIGH: "bg-severity-high",
  MEDIUM: "bg-severity-medium",
  LOW: "bg-severity-low",
  INFO: "bg-severity-info",
};

export const FindingCard = memo(function FindingCard({
  finding,
  defaultExpanded = false,
  sourceLabel,
}: FindingCardProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const detailsId = useId();

  return (
    <Card
      className={`border-l-4 p-0 ${SEVERITY_RAIL[finding.severity]}`}
      interactive
    >
      <button
        type="button"
        onClick={() => setExpanded((current) => !current)}
        aria-expanded={expanded}
        aria-controls={detailsId}
        className="focus-ring flex w-full flex-wrap items-start justify-between gap-x-4 gap-y-1.5 rounded-lg p-3 text-left transition-colors duration-base hover:bg-surface-elevated/60 sm:flex-nowrap"
      >
        <div className="flex min-w-0 flex-1 items-start gap-3">
          <SeverityBadge severity={finding.severity} className="mt-0.5 shrink-0" />
          <div className="min-w-0 flex-1">
            <SectionHeader as="h3" size="sm" className="break-words">
              {finding.title}
            </SectionHeader>
            <p className="mt-0.5 flex flex-wrap items-center gap-x-1.5 break-words text-xs uppercase tracking-wide text-text-muted">
              <span>{finding.category}</span>
              <span aria-hidden="true">·</span>
              <span className="normal-case tracking-normal">
                {finding.detector_ids.length === 1
                  ? formatDetectorId(finding.detector_ids[0])
                  : `${finding.detector_ids.length} detectors`}
              </span>
              <span aria-hidden="true">·</span>
              <span className="normal-case tracking-normal">
                {formatObservedAtRange(finding.observed_at_range)}
              </span>
              {sourceLabel && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="normal-case tracking-normal">{sourceLabel}</span>
                </>
              )}
            </p>
            {!expanded && (
              <p className="mt-1.5 line-clamp-1 text-sm text-text-secondary">
                {finding.explanation}
              </p>
            )}
          </div>
        </div>

        <div className="ml-auto flex shrink-0 items-center gap-2.5">
          <div className="w-[4.5rem] rounded-lg bg-surface-sunken px-2 py-1.5 text-right">
            <p className="text-[9px] uppercase tracking-wide text-text-muted">Priority</p>
            <p className="font-data text-base font-semibold leading-none text-text-primary">
              {finding.risk_score}
              <span className="text-[10px] text-text-muted">/100</span>
            </p>
            <div
              className="mt-1 h-1 w-full overflow-hidden rounded-full bg-surface-sunken"
              role="img"
              aria-label={`Priority score ${finding.risk_score} of 100`}
            >
              <div
                className={`h-full rounded-full ${SEVERITY_BG[finding.severity]}`}
                style={{ width: `${Math.max(0, Math.min(100, finding.risk_score))}%` }}
              />
            </div>
          </div>
          <ChevronDownIcon
            className={`h-4 w-4 shrink-0 text-text-muted transition-transform duration-base ${
              expanded ? "motion-safe:rotate-180" : ""
            }`}
          />
        </div>
      </button>

      {expanded && (
        <div
          id={detailsId}
          className="rounded-b-lg border-t border-surface-border bg-surface-sunken/30 px-4 pb-4 pt-3"
        >
          <FindingDetails finding={finding} />
        </div>
      )}
    </Card>
  );
});