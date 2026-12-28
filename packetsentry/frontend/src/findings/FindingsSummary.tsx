import type { Finding } from "../api/types";
import { Card } from "../design-system/Card";
import { SEVERITY_ORDER } from "./types";
import type { SeverityFilterValue } from "./types";

interface FindingsSummaryProps {
  findings: Finding[];
  /** Currently active severity quick-filter, or `"ALL"` when unfiltered - drives which tile renders as selected. */
  activeSeverity: SeverityFilterValue;
  /** Clicking a tile applies that severity as the filter; clicking the total (or the already-active tile) clears it back to `"ALL"`. */
  onSelectSeverity: (value: SeverityFilterValue) => void;
}

const SEVERITY_LABEL: Record<string, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

/**
 * Stage 29: each present severity's `border-l-*` rail color, reusing
 * the exact scale `FindingCard`/`SeverityBadge` already use - never a
 * new color introduced just for this panel.
 */
const SEVERITY_RAIL: Record<string, string> = {
  CRITICAL: "border-l-severity-critical",
  HIGH: "border-l-severity-high",
  MEDIUM: "border-l-severity-medium",
  LOW: "border-l-severity-low",
  INFO: "border-l-severity-info",
};

/**
 * Stage 21: a compact "what's actually in this result set" strip -
 * total count plus a per-severity breakdown, both computed directly
 * from `findings` (never a separate metric endpoint, never a
 * fabricated "risk score" or "threat level" that isn't one of the
 * backend's own fields). Severities with a zero count are omitted
 * rather than shown as "0" - a short list of what's actually present
 * scans faster than a full always-five-item grid.
 *
 * Stage 29: restyled from a badge-and-count row into a row of
 * severity stat blocks (colored left rail + large count + label) -
 * same underlying `counts` computation, no new data source, just a
 * denser, more scannable visual treatment consistent with
 * `FindingCard`'s own severity-rail language.
 *
 * Stage 31: each tile is now a real quick-filter control, not just a
 * readout - clicking a severity applies `FindingsList`'s own
 * `severityFilter` state (the exact same state `SeverityFilter`'s
 * dropdown already controls; this is a second, faster entry point
 * into it, not a parallel filter). Clicking the already-active tile,
 * or the total, clears back to "ALL". No new data or state is
 * introduced - `FindingsList` remains the single owner of
 * `severityFilter`.
 */
export function FindingsSummary({ findings, activeSeverity, onSelectSeverity }: FindingsSummaryProps) {
  const counts = new Map<string, number>();
  for (const finding of findings) {
    counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
  }
  const present = SEVERITY_ORDER.filter((severity) => counts.has(severity));

  return (
    <Card className="p-3">
      <div className="flex flex-wrap items-stretch gap-2.5">
        <button
          type="button"
          onClick={() => onSelectSeverity("ALL")}
          aria-pressed={activeSeverity === "ALL"}
          className={`focus-ring flex min-w-[6rem] flex-col justify-center rounded-xl border-r px-1 pr-3.5 text-left transition-colors duration-base ${
            activeSeverity === "ALL"
              ? "border-surface-border bg-accent-violet/10"
              : "border-surface-border/70 hover:bg-white/5"
          }`}
        >
          <span className="font-data text-2xl font-semibold leading-none text-text-primary">
            {findings.length}
          </span>
          <span className="mt-1 text-[10px] uppercase tracking-wide text-text-muted">
            total {findings.length === 1 ? "finding" : "findings"}
          </span>
        </button>

        {present.map((severity) => {
          const isActive = activeSeverity === severity;
          return (
            <button
              key={severity}
              type="button"
              onClick={() => onSelectSeverity(isActive ? "ALL" : severity)}
              aria-pressed={isActive}
              className={`focus-ring flex min-w-[5.5rem] flex-1 flex-col justify-center border-l-2 px-3.5 py-1.5 text-left transition-[background-color] duration-base ${SEVERITY_RAIL[severity]} ${
                isActive ? "bg-accent/10" : "bg-surface-sunken hover:bg-surface-elevated"
              }`}
            >
              <span className="font-data text-lg font-semibold leading-none text-text-primary">
                {counts.get(severity)}
              </span>
              <span className="mt-1 text-[10px] uppercase tracking-wide text-text-muted">
                {SEVERITY_LABEL[severity] ?? severity}
              </span>
            </button>
          );
        })}
      </div>
    </Card>
  );
}