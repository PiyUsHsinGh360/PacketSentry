import { Badge } from "../design-system/Badge";
import { formatSessionTime } from "./formatting";
import type { SessionAnalysis } from "../session/types";

interface AnalysisSourceListProps {
  analyses: SessionAnalysis[];
  /** "wrap" (default) is Overview's flat wrapped-badge treatment. "stacked" is a denser one-row-per-capture list for narrow rails (Findings). */
  variant?: "wrap" | "stacked";
}

export function AnalysisSourceList({ analyses, variant = "wrap" }: AnalysisSourceListProps) {
  if (variant === "stacked") {
    return (
      <div className="space-y-1.5">
        {analyses.map((analysis) => (
          <div
            key={analysis.id}
            className="rounded-xl bg-surface-sunken px-3 py-2"
          >
            <p className="break-all font-data text-xs text-text-primary">{analysis.filename}</p>
            <p className="mt-0.5 text-[10px] text-text-muted">
              {formatSessionTime(analysis.analyzedAt)} &middot;{" "}
              {analysis.findings.length === 1
                ? "1 finding"
                : `${analysis.findings.length} findings`}
            </p>
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="flex flex-wrap gap-2">
      {analyses.map((analysis) => (
        <Badge key={analysis.id} tone="neutral" className="max-w-full">
          <span className="break-all font-data">{analysis.filename}</span>
          <span className="shrink-0 text-text-muted">
            &middot; {formatSessionTime(analysis.analyzedAt)} &middot;{" "}
            {analysis.findings.length === 1
              ? "1 finding"
              : `${analysis.findings.length} findings`}
          </span>
        </Badge>
      ))}
    </div>
  );
}