import type { IconProps } from "./types";

/**
 * PacketSentry's product mark: three connected nodes, forming the
 * simplest possible visual reference to a network graph. Deliberately
 * not a shield, lock, or hacker-silhouette cliché - PacketSentry
 * analyzes network structure, so the mark reflects that literally
 * and abstractly rather than through generic "security" iconography.
 * Same motif is reused for `public/favicon.svg` so the product mark
 * is consistent between the browser tab and the app itself.
 */
export function ProductMarkIcon({ className = "h-5 w-5" }: IconProps) {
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
      <line x1="6" y1="17" x2="12" y2="7" />
      <line x1="18" y1="17" x2="12" y2="7" />
      <line x1="6" y1="17" x2="18" y2="17" />
      <circle cx="6" cy="17" r="1.75" fill="currentColor" stroke="none" />
      <circle cx="18" cy="17" r="1.75" fill="currentColor" stroke="none" />
      <circle cx="12" cy="7" r="1.75" fill="currentColor" stroke="none" />
    </svg>
  );
}
