import type { IconProps } from "./types";

export function FindingsIcon({ className = "h-5 w-5" }: IconProps) {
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
      <line x1="5" y1="3" x2="5" y2="21" />
      <path d="M5 4 L18 4 L14.5 8 L18 12 L5 12" />
    </svg>
  );
}
