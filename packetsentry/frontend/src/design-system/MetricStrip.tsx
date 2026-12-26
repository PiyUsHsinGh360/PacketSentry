import type { ReactNode } from "react";

interface MetricStripItem {
  value: string | number;
  label: string;
}

interface MetricStripProps {
  items: MetricStripItem[];
  /** Typically the page's primary CTA `Button`, rendered as-is on the trailing edge. */
  action?: ReactNode;
}

/**
 * Stage 31: the compact "metric tiles + primary CTA" bar, matching
 * the reference dashboard's bottom bar - extracted out of
 * `pages/Overview.tsx` (previously inline) so its layout/spacing can
 * be edited once, independently of the page composition around it,
 * and reused by a future page without copy-pasting the markup.
 * `items` must already be real, already-computed values - this
 * component only lays out whatever it's given.
 *
 * Tile layout verified against the reference's own `BottomBar.css`
 * (`.bottombar-stat-card`: `padding: 10px 14px`, value+label on one
 * baseline via `.bottombar-stat-content { align-items: baseline }`,
 * not the stacked value-over-label an earlier pass here used).
 */
export function MetricStrip({ items, action }: MetricStripProps) {
  return (
    <div className="flex flex-col gap-2.5 rounded-2xl border border-surface-border/70 bg-surface-raised/70 p-3 backdrop-blur-sm sm:flex-row sm:items-center">
      <div className="grid flex-1 grid-cols-2 gap-2.5 sm:grid-cols-4">
        {items.map((item) => (
          <MetricTile key={item.label} value={item.value} label={item.label} />
        ))}
      </div>
      {action}
    </div>
  );
}

function MetricTile({ value, label }: MetricStripItem) {
  return (
    <div className="flex items-center justify-between rounded-xl border border-surface-border/70 bg-surface-elevated/40 px-3.5 py-2.5">
      <div className="flex min-w-0 items-baseline gap-2">
        <span className="font-data text-lg font-semibold leading-none text-text-primary">
          {value}
        </span>
        <span className="truncate text-[10px] text-text-muted">{label}</span>
      </div>
    </div>
  );
}
