interface DonutSegment {
  label: string;
  value: number;
  /** A hex/CSS color - callers pass a fixed semantic color (e.g. a severity color), never a randomly generated one. */
  color: string;
}

interface DonutChartProps {
  segments: DonutSegment[];
  /** Shown centered inside the ring - typically the total. */
  centerValue: string | number;
  centerLabel: string;
  size?: number;
}

/**
 * Stage 31: a small, dependency-free SVG donut chart - built to match
 * the reference dashboard's "Risk by Application" ring (proportional
 * arcs, a hollow center showing one real aggregate number) without
 * adding a charting library for a single visualization. `segments`
 * must already be real counts (e.g. findings-by-severity) - this
 * component has no opinion on the data, it only lays out whatever
 * `value`s it's given as proportional arcs; a caller passing a single
 * fabricated number would be a caller-side violation of the
 * project's "real data only" rule, not something this component can
 * enforce.
 *
 * Zero-value segments are skipped entirely (a 0-length arc would
 * still consume a tiny sliver of stroke-dasharray rounding) - if
 * every segment is zero the ring renders as an plain empty track,
 * not a fabricated full circle.
 */
export function DonutChart({ segments, centerValue, centerLabel, size = 128 }: DonutChartProps) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  const radius = size / 2 - 10;
  const circumference = 2 * Math.PI * radius;
  const center = size / 2;

  let offset = 0;
  const arcs = segments
    .filter((s) => s.value > 0)
    .map((segment) => {
      const fraction = total > 0 ? segment.value / total : 0;
      const dash = fraction * circumference;
      const arc = (
        <circle
          key={segment.label}
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke={segment.color}
          strokeWidth={12}
          strokeDasharray={`${dash} ${circumference - dash}`}
          strokeDashoffset={-offset}
          strokeLinecap="butt"
          transform={`rotate(-90 ${center} ${center})`}
        />
      );
      offset += dash;
      return arc;
    });

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-hidden="true">
        <circle cx={center} cy={center} r={radius} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth={12} />
        {arcs}
      </svg>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-data text-xl font-semibold leading-none text-text-primary">
          {centerValue}
        </span>
        <span className="mt-1 text-center text-[9px] uppercase leading-tight tracking-wide text-text-muted">
          {centerLabel}
        </span>
      </div>
    </div>
  );
}

export type { DonutSegment };
