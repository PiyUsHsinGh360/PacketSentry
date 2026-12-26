import { Select } from "../design-system/Select";
import type { DetectorFilterValue } from "./types";
import { formatDetectorId } from "./formatting";

interface DetectorFilterProps {
  value: DetectorFilterValue;
  onChange: (value: DetectorFilterValue) => void;
  /** Distinct detector_ids actually present across the current findings, sorted alphabetically. */
  availableDetectors: string[];
  id: string;
}

/**
 * Stage 21: mirrors `SeverityFilter`'s shape and accessibility
 * approach. Options come entirely from `availableDetectors` - built
 * by the parent from the real `Finding.detector_ids` values, never a
 * fixed catalog, so this filter automatically reflects whichever
 * detectors actually fired in this analysis and nothing else.
 *
 * Stage 31: control chrome now lives in the shared `Select`
 * primitive, same one `SeverityFilter`/`SortControl` use.
 */
export function DetectorFilter({
  value,
  onChange,
  availableDetectors,
  id,
}: DetectorFilterProps) {
  if (availableDetectors.length <= 1) {
    // A single (or zero) distinct detector means this filter can
    // never narrow anything - omit it rather than show a dropdown
    // with no meaningful choice.
    return null;
  }

  return (
    <Select
      id={id}
      label="Detector"
      value={value}
      onChange={(event) => onChange(event.target.value as DetectorFilterValue)}
    >
      <option value="ALL">All detectors</option>
      {availableDetectors.map((detectorId) => (
        <option key={detectorId} value={detectorId}>
          {formatDetectorId(detectorId)}
        </option>
      ))}
    </Select>
  );
}
