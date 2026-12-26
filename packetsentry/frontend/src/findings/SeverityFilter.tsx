import type { Severity } from "../api/types";
import { Select } from "../design-system/Select";
import type { SeverityFilterValue } from "./types";
import { SEVERITY_ORDER } from "./types";

interface SeverityFilterProps {
  value: SeverityFilterValue;
  onChange: (value: SeverityFilterValue) => void;
  /** Only severities actually present in the current findings - never a fixed five-item list regardless of what exists. */
  availableSeverities: Severity[];
  id: string;
}

const SEVERITY_LABELS: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

/**
 * Stage 21: options limited to severities actually present in the
 * result set, so the control never offers a filter that would always
 * show zero results.
 *
 * Stage 31: the control chrome itself lives in the shared `Select`
 * primitive (matches `DetectorFilter`/`SortControl`'s) - this
 * component now only owns severity-specific option data.
 */
export function SeverityFilter({
  value,
  onChange,
  availableSeverities,
  id,
}: SeverityFilterProps) {
  const orderedAvailable = SEVERITY_ORDER.filter((severity) =>
    availableSeverities.includes(severity),
  );

  return (
    <Select
      id={id}
      label="Severity"
      value={value}
      onChange={(event) => onChange(event.target.value as SeverityFilterValue)}
    >
      <option value="ALL">All severities</option>
      {orderedAvailable.map((severity) => (
        <option key={severity} value={severity}>
          {SEVERITY_LABELS[severity]}
        </option>
      ))}
    </Select>
  );
}
