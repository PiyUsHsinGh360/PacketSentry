interface BarDatum {
  label: string;
  value: number;
  /** A fixed semantic color per bar (e.g. a severity or detector color). */
  color: string;
}

interface BarChartProps {
  data: BarDatum[];
  height?: number;
}

/**
 * Stage 31: a compact, dependency-free vertical bar chart matching
 * the reference dashboard's "Event Severity" panel language - a thin
 * baseline axis, short semantic-colored bars, small labels beneath.
 * `data` must already be real, already-computed values (per-detector
 * or per-severity finding counts) - this component only lays out
 * whatever it's given, it does not fabricate or smooth any value.
 * Renders nothing but the empty baseline if every value is 0, rather
 * than drawing misleading full-height bars for zero data.
 */
export function BarChart({ data, height = 120 }: BarChartProps) {
  const max = Math.max(1, ...data.map((d) => d.value));

  return (
    <div className="w-full">
      <div
        className="flex items-end gap-2.5 border-b border-surface-border/70 px-1"
        style={{ height }}
      >
        {data.map((datum) => {
          const barHeight = datum.value > 0 ? Math.max(6, (datum.value / max) * (height - 12)) : 2;
          return (
            <div key={datum.label} className="flex flex-1 flex-col items-center justify-end gap-1">
              <span className="font-data text-[10px] text-text-muted">
                {datum.value > 0 ? datum.value : ""}
              </span>
              <div
                className="w-full max-w-[22px] rounded-t-sm transition-[height] duration-base"
                style={{ height: barHeight, backgroundColor: datum.color }}
                role="img"
                aria-label={`${datum.label}: ${datum.value}`}
              />
            </div>
          );
        })}
      </div>
      <div className="mt-1.5 flex gap-2.5 px-1">
        {data.map((datum) => (
          <span
            key={datum.label}
            className="flex-1 truncate text-center text-[9px] uppercase tracking-wide text-text-muted"
          >
            {datum.label}
          </span>
        ))}
      </div>
    </div>
  );
}

export type { BarDatum };
