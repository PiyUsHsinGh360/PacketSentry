import { useMemo, useState } from "react";
import type { Finding, Severity } from "../api/types";
import { EmptyState } from "../design-system/EmptyState";
import { Button } from "../design-system/Button";
import { FindingCard } from "../components/FindingCard";
import { FindingsSummary } from "./FindingsSummary";
import { FindingsToolbar } from "./FindingsToolbar";
import type { DetectorFilterValue, SeverityFilterValue, SortOrder } from "./types";

interface FindingsListProps {
  findings: Finding[];
  /**
   * Stage 24: optional per-finding source lookup passed straight
   * through to each `FindingCard`. Omitted by `Analyze.tsx`'s
   * single-analysis usage; provided by the session-wide `Findings`
   * page. Every filter/sort/empty-state rule below is unaffected -
   * this only changes what each card displays, never which findings
   * are present or how they're ordered.
   */
  getSourceLabel?: (finding: Finding) => string | undefined;
}

const DEFAULT_SEVERITY_FILTER: SeverityFilterValue = "ALL";
const DEFAULT_DETECTOR_FILTER: DetectorFilterValue = "ALL";
const DEFAULT_SORT_ORDER: SortOrder = "priority-desc";

/**
 * Stage 21: turns the flat "map over findings" that `Analyze.tsx`
 * used through Stage 20 into a structured, scalable findings
 * workspace - summary, filter/sort toolbar, and the list itself, all
 * driven by state owned here and nowhere else (`FindingCard` only
 * owns its own expand/collapse; `FindingsToolbar` and its child
 * controls are fully controlled, owning no state of their own).
 *
 * Filtering and sorting operate purely client-side over the
 * `findings` array already returned by `POST /api/v1/analyze` - no
 * new request, no backend involvement, no recalculation of severity
 * or risk_score (both remain exactly what the backend computed).
 *
 * Case A vs case B (see `docs/UI_UX_SPEC.md`'s Stage 21 section):
 * `findings.length === 0` ("no findings detected" - nothing to filter
 * at all) is rendered as a plain, filter-free `EmptyState`, distinct
 * from `visibleFindings.length === 0` with `findings.length > 0`
 * ("your filters matched nothing") - which offers a way back out
 * instead of implying the capture was clean.
 *
 * Stage 24: also reused, unmodified, by the session-wide `Findings`
 * page - it flattens findings across multiple in-session analyses
 * into one array and passes `getSourceLabel`, so no second
 * filtering/sorting implementation exists for that page.
 */
export function FindingsList({ findings, getSourceLabel }: FindingsListProps) {
  const [severityFilter, setSeverityFilter] = useState<SeverityFilterValue>(
    DEFAULT_SEVERITY_FILTER,
  );
  const [detectorFilter, setDetectorFilter] = useState<DetectorFilterValue>(
    DEFAULT_DETECTOR_FILTER,
  );
  const [sortOrder, setSortOrder] = useState<SortOrder>(DEFAULT_SORT_ORDER);

  const availableSeverities = useMemo(() => {
    const present = new Set<Severity>();
    for (const finding of findings) present.add(finding.severity);
    return Array.from(present);
  }, [findings]);

  const availableDetectors = useMemo(() => {
    const present = new Set<string>();
    for (const finding of findings) {
      for (const detectorId of finding.detector_ids) present.add(detectorId);
    }
    return Array.from(present).sort();
  }, [findings]);

  const visibleFindings = useMemo(() => {
    const filtered = findings.filter((finding) => {
      if (severityFilter !== "ALL" && finding.severity !== severityFilter) {
        return false;
      }
      if (
        detectorFilter !== "ALL" &&
        !finding.detector_ids.includes(detectorFilter)
      ) {
        return false;
      }
      return true;
    });

    // A fresh array from `.filter()` above - safe to sort in place
    // without mutating the original `findings` prop.
    filtered.sort((a, b) =>
      sortOrder === "priority-desc"
        ? b.risk_score - a.risk_score
        : a.risk_score - b.risk_score,
    );
    return filtered;
  }, [findings, severityFilter, detectorFilter, sortOrder]);

  const isFiltered =
    severityFilter !== DEFAULT_SEVERITY_FILTER ||
    detectorFilter !== DEFAULT_DETECTOR_FILTER;

  function resetFilters() {
    setSeverityFilter(DEFAULT_SEVERITY_FILTER);
    setDetectorFilter(DEFAULT_DETECTOR_FILTER);
    setSortOrder(DEFAULT_SORT_ORDER);
  }

  if (findings.length === 0) {
    return (
      <EmptyState
        title="No findings detected"
        description="The detection engine did not flag any suspicious behavior in this capture."
      />
    );
  }

  return (
    <div className="space-y-3">
      <FindingsSummary
        findings={findings}
        activeSeverity={severityFilter}
        onSelectSeverity={setSeverityFilter}
      />

      <FindingsToolbar
        severityFilter={severityFilter}
        onSeverityFilterChange={setSeverityFilter}
        availableSeverities={availableSeverities}
        detectorFilter={detectorFilter}
        onDetectorFilterChange={setDetectorFilter}
        availableDetectors={availableDetectors}
        sortOrder={sortOrder}
        onSortOrderChange={setSortOrder}
        visibleCount={visibleFindings.length}
        totalCount={findings.length}
        isFiltered={isFiltered}
        onReset={resetFilters}
      />

      {visibleFindings.length === 0 ? (
        <EmptyState
          title="No findings match the current filters"
          description="Try a different severity or detector, or clear the active filters."
          action={
            <Button type="button" variant="secondary" onClick={resetFilters}>
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="space-y-2">
          {visibleFindings.map((finding) => (
            <FindingCard
              key={finding.finding_id}
              finding={finding}
              sourceLabel={getSourceLabel?.(finding)}
            />
          ))}
        </div>
      )}
    </div>
  );
}