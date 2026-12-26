import { Select } from "../design-system/Select";
import type { SortOrder } from "./types";

interface SortControlProps {
  value: SortOrder;
  onChange: (value: SortOrder) => void;
  id: string;
}

/**
 * Stage 21: a single dimension (priority score, high vs low) rather
 * than a multi-field sort menu - `docs/DEVELOPMENT_LOG.md`/the Stage
 * 21 prompt are explicit that sort should stay simple, and
 * `risk_score` is the only field the backend positions as a
 * prioritization signal (see `types.ts`'s `SortOrder` docstring).
 *
 * Stage 31: control chrome now lives in the shared `Select`
 * primitive, same one `SeverityFilter`/`DetectorFilter` use.
 */
export function SortControl({ value, onChange, id }: SortControlProps) {
  return (
    <Select
      id={id}
      label="Sort by priority"
      value={value}
      onChange={(event) => onChange(event.target.value as SortOrder)}
    >
      <option value="priority-desc">Highest first</option>
      <option value="priority-asc">Lowest first</option>
    </Select>
  );
}
