import type { IconProps } from "./types";

export function UploadIcon({ className = "h-5 w-5" }: IconProps) {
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
      <path d="M12 15 L12 3" />
      <polyline points="7,8 12,3 17,8" />
      <path d="M4 15 L4 19 A2 2 0 0 0 6 21 L18 21 A2 2 0 0 0 20 19 L20 15" />
    </svg>
  );
}
