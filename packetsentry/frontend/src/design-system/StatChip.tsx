import type { ComponentType } from "react";
import type { IconProps } from "./icons/types";

interface StatChipProps {
  label: string;
  value: string | number;
  icon?: ComponentType<IconProps>;
  className?: string;
}

/**
 * Stage 29: a compact "value + label" chip for a short horizontal
 * strip of real facts - e.g. Analyze's post-analysis packet/flow/host/
 * finding counts, or Overview's static detector-coverage facts. Every
 * consumer of this component must pass a real, already-known number
 * or fact (a backend response field, or a genuinely fixed product
 * fact such as "6 detectors") - this component has no opinion on that
 * and enforces nothing; the "no fabricated metric" rule lives in each
 * page's own docstring, not here. Visually restrained: no color unless
 * the caller's `value`/`label` text itself carries meaning (this
 * component never colors by severity or by good/bad, since none of
 * its current uses are that kind of number).
 */
export function StatChip({ label, value, icon: Icon, className = "" }: StatChipProps) {
  return (
    <div
      className={`flex items-center gap-2.5 rounded-xl border border-surface-border/70 bg-surface-sunken px-3 py-2.5 ${className}`}
    >
      {Icon && (
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-accent-violet/25 to-accent-fuchsia/15 text-accent-violet-bright">
          <Icon className="h-3.5 w-3.5" />
        </span>
      )}
      <div className="min-w-0">
        <p className="truncate font-data text-sm font-semibold leading-none text-text-primary">
          {value}
        </p>
        <p className="mt-1 truncate text-[10px] uppercase tracking-wide text-text-muted">{label}</p>
      </div>
    </div>
  );
}