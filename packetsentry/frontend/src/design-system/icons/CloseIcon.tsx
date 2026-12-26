import type { IconProps } from "./types";

/**
 * Stage 23: closes the off-canvas `Sidebar` drawer below the `lg`
 * breakpoint - used both as the TopBar toggle's "open" state icon
 * and as the drawer's own in-panel close control (see
 * `layout/Sidebar.tsx`, `layout/TopBar.tsx`).
 */
export function CloseIcon({ className = "h-5 w-5" }: IconProps) {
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
      <path d="M6 6 L18 18" />
      <path d="M18 6 L6 18" />
    </svg>
  );
}
