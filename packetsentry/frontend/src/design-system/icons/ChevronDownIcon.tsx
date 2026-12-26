import type { IconProps } from "./types";

/**
 * Stage 21: expand/collapse affordance for `FindingCard`. Rotated via
 * `transform` by the caller rather than swapped for a separate
 * "chevron up" icon - one glyph, one source of truth for its shape.
 */
export function ChevronDownIcon({ className = "h-5 w-5" }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <polyline points="6,9 12,15 18,9" />
    </svg>
  );
}
