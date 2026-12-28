import type { Severity } from "../api/types";

/**
 * Stage 31: the one place severity display labels and chart colors
 * are defined. Previously `pages/Overview.tsx` alone had its own
 * `SEVERITY_LABEL`/`SEVERITY_HEX` maps; once `pages/Findings.tsx`
 * needed the identical severity donut treatment, duplicating those
 * maps a second time would have let the two pages' severity colors
 * silently drift apart over a future edit. `SEVERITY_DOT` (Tailwind
 * utility classes, for plain `<span>` dots) stays separate from
 * `SEVERITY_HEX` (raw hex, for inline SVG `stroke`/`style` props in
 * `DonutChart`/`BarChart`) because Tailwind's JIT compiler cannot
 * generate a class from a runtime-interpolated hex string - the two
 * representations of "the same five colors" have to be kept as two
 * literal maps for that reason, not because they're conceptually
 * different.
 */
export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

/** Matches `tailwind.config.js`'s `severity.*` token values exactly. */
export const SEVERITY_HEX: Record<Severity, string> = {
  CRITICAL: "#b92246",
  HIGH: "#b54512",
  MEDIUM: "#875904",
  LOW: "#1663af",
  INFO: "#53657a",
};

export const SEVERITY_DOT: Record<Severity, string> = {
  CRITICAL: "bg-severity-critical",
  HIGH: "bg-severity-high",
  MEDIUM: "bg-severity-medium",
  LOW: "bg-severity-low",
  INFO: "bg-severity-info",
};
