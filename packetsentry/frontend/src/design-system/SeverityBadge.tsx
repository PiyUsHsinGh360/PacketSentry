import type { Severity } from "../api/types";

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
}

/**
 * Dedicated severity indicator - uses the `severity-*` token scale,
 * which `docs/UI_UX_SPEC.md` reserves exclusively for finding
 * severity and never anything else in the product. `Badge`'s tones
 * (neutral/success/warning/danger) use the separate `state-*` scale
 * for system/connectivity status, so severity is never rendered with
 * `Badge` - this component exists specifically to keep those two
 * color systems from colliding (see `Badge.tsx`'s own docstring,
 * which already flags this).
 *
 * Never color-only: the severity word is always rendered as text
 * alongside the dot, exactly like `StatusIndicator`.
 */
const severityStyles: Record<Severity, { dot: string; text: string; ring: string }> = {
  CRITICAL: {
    dot: "bg-severity-critical",
    text: "text-severity-critical",
    ring: "border-severity-critical/30 bg-severity-critical/10",
  },
  HIGH: {
    dot: "bg-severity-high",
    text: "text-severity-high",
    ring: "border-severity-high/30 bg-severity-high/10",
  },
  MEDIUM: {
    dot: "bg-severity-medium",
    text: "text-severity-medium",
    ring: "border-severity-medium/30 bg-severity-medium/10",
  },
  LOW: {
    dot: "bg-severity-low",
    text: "text-severity-low",
    ring: "border-severity-low/30 bg-severity-low/10",
  },
  INFO: {
    dot: "bg-severity-info",
    text: "text-severity-info",
    ring: "border-severity-info/30 bg-severity-info/10",
  },
};

export function SeverityBadge({ severity, className = "" }: SeverityBadgeProps) {
  const style = severityStyles[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold ${style.ring} ${className}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} aria-hidden="true" />
      <span className={style.text}>{severity}</span>
    </span>
  );
}