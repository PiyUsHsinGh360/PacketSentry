import type { ComponentType, ReactNode } from "react";
import type { IconProps } from "./icons/types";

interface WidgetHeaderProps {
  icon: ComponentType<IconProps>;
  title: string;
  /** Optional trailing element - a real nav/action button, a live count, etc. Never decorative-only chrome pretending to be interactive. */
  trailing?: ReactNode;
}

/**
 * Stage 30: the compact "icon + title (+ trailing action/count)"
 * header used at the top of every dashboard-style panel (Overview's
 * multi-panel grid, Evaluation's per-detector quick-scan strip). A
 * smaller, denser sibling of `PageHeader` (which is for a whole
 * page's top-level title, not a panel inside one) - introduced once
 * this pattern was about to be hand-rolled slightly differently
 * across several panels in the same page, the same reasoning that
 * produced `PageHeader` in Stage 29.
 *
 * Stage 31: verified directly against the reference dashboard's own
 * `WidgetCard.css`/`.jsx` (`widget-card-title-icon { color:
 * var(--text-secondary) }`, `.widget-card-title { font-weight: 500 }`
 * with no `text-transform`) - a muted, non-bold, sentence-case icon
 * and title, not the bold uppercase treatment an earlier pass here
 * guessed at.
 */
export function WidgetHeader({ icon: Icon, title, trailing }: WidgetHeaderProps) {
  return (
    <div className="flex items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <Icon className="h-[15px] w-[15px] shrink-0 text-text-secondary" />
        <h3 className="text-[13px] font-medium text-text-primary">{title}</h3>
      </div>
      {trailing}
    </div>
  );
}