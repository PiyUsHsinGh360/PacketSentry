import type { IconProps } from "./types";

/**
 * Stage 23: mobile/compact-viewport navigation toggle affordance -
 * opens the off-canvas `Sidebar` drawer below the `lg` breakpoint
 * (see `layout/TopBar.tsx`). Purely decorative alongside a labeled,
 * `aria-expanded` button - never the sole indicator of state.
 */
export function MenuIcon({ className = "h-5 w-5" }: IconProps) {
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
      <path d="M4 7 L20 7" />
      <path d="M4 12 L20 12" />
      <path d="M4 17 L20 17" />
    </svg>
  );
}
