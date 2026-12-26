import type { Severity } from "../api/types";
import { Button } from "../design-system/Button";
import type {
  DetectorFilterValue,
  SeverityFilterValue,
  SortOrder,
} from "./types";
import { DetectorFilter } from "./DetectorFilter";
import { SeverityFilter } from "./SeverityFilter";
import { SortControl } from "./SortControl";

interface FindingsToolbarProps {
  severityFilter: SeverityFilterValue;
  onSeverityFilterChange: (value: SeverityFilterValue) => void;
  availableSeverities: Severity[];
  detectorFilter: DetectorFilterValue;
  onDetectorFilterChange: (value: DetectorFilterValue) => void;
  availableDetectors: string[];
  sortOrder: SortOrder;
  onSortOrderChange: (value: SortOrder) => void;
  visibleCount: number;
  totalCount: number;
  isFiltered: boolean;
  onReset: () => void;
}

/**
 * Stage 21: a fully controlled toolbar - all state lives in
 * `FindingsList`, this component only renders controls and reports
 * changes. Keeps each control (`SeverityFilter`, `DetectorFilter`,
 * `SortControl`, the reset button) independently editable without
 * touching this file's layout, per the project's permanent
 * component-editability requirement.
 *
 * Wraps naturally onto a second row at narrow widths (`flex-wrap`)
 * rather than shrinking controls or introducing a separate mobile
 * layout - consistent with Stage 21's "wrap, don't miniaturize"
 * responsive guidance.
 */
export function FindingsToolbar({
  severityFilter,
  onSeverityFilterChange,
  availableSeverities,
  detectorFilter,
  onDetectorFilterChange,
  availableDetectors,
  sortOrder,
  onSortOrderChange,
  visibleCount,
  totalCount,
  isFiltered,
  onReset,
}: FindingsToolbarProps) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 rounded-2xl border border-surface-border/70 bg-surface-raised/70 p-3 backdrop-blur-sm">
      <div className="flex flex-wrap items-end gap-3">
        <SeverityFilter
          id="findings-severity-filter"
          value={severityFilter}
          onChange={onSeverityFilterChange}
          availableSeverities={availableSeverities}
        />
        <DetectorFilter
          id="findings-detector-filter"
          value={detectorFilter}
          onChange={onDetectorFilterChange}
          availableDetectors={availableDetectors}
        />
        <SortControl
          id="findings-sort-control"
          value={sortOrder}
          onChange={onSortOrderChange}
        />
        {isFiltered && (
          <Button
            type="button"
            variant="secondary"
            onClick={onReset}
            className="mb-px"
          >
            Clear filters
          </Button>
        )}
      </div>

      <p className="text-sm text-text-muted" aria-live="polite">
        {isFiltered ? (
          <>
            Showing{" "}
            <span className="font-data text-text-secondary">
              {visibleCount}
            </span>{" "}
            of{" "}
            <span className="font-data text-text-secondary">
              {totalCount}
            </span>{" "}
            {totalCount === 1 ? "finding" : "findings"}
          </>
        ) : (
          <>
            <span className="font-data text-text-secondary">
              {totalCount}
            </span>{" "}
            {totalCount === 1 ? "finding" : "findings"}
          </>
        )}
      </p>
    </div>
  );
}