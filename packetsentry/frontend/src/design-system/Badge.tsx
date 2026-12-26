import type { PropsWithChildren } from "react";

interface BadgeProps {
  tone?: "neutral" | "success" | "warning" | "danger";
  className?: string;
}

const toneStyles: Record<NonNullable<BadgeProps["tone"]>, string> = {
  neutral: "bg-surface-elevated/80 text-text-secondary border-surface-border",
  success: "bg-state-success/15 text-state-success border-state-success/30",
  warning: "bg-state-warning/15 text-state-warning border-state-warning/30",
  danger: "bg-state-danger/15 text-state-danger border-state-danger/30",
};

/** Small pill label. For severity specifically, use SeverityBadge instead. */
export function Badge({
  tone = "neutral",
  className = "",
  children,
}: PropsWithChildren<BadgeProps>) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[6px] border px-2 py-0.5 text-[9px] font-medium ${toneStyles[tone]} ${className}`}
    >
      {children}
    </span>
  );
}