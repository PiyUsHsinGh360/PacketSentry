import { Card } from "../design-system/Card";
import { WidgetHeader } from "../design-system/WidgetHeader";
import { EmptyState } from "../design-system/EmptyState";
import { StatChip } from "../design-system/StatChip";
import { AnalyzeIcon } from "../design-system/icons/AnalyzeIcon";
import { AlertTriangleIcon } from "../design-system/icons/AlertTriangleIcon";
import { formatSessionTime, formatDetectorId } from "../findings/formatting";
import { SEVERITY_ORDER } from "../findings/types";
import { SEVERITY_LABEL, SEVERITY_DOT } from "../findings/severityColors";
import type { SessionAnalysis } from "../session/types";

interface EvaluationLatestAnalysisProps {
  analyses: SessionAnalysis[];
}

/**
 * "Latest PCAP analysis" - the real, unlabeled capture this browser
 * tab most recently analyzed (`analyses[0]`, App.tsx's
 * most-recent-first `sessionAnalyses` order). Deliberately separate
 * from `EvaluationContext`'s built-in labeled-corpus stats: a real
 * capture has no ground-truth labels, so its findings can never be
 * scored as TP/FP/FN/TN or rolled into precision/recall/F1 - doing so
 * would be scientifically incorrect. This surfaces only facts the app
 * already has in `sessionAnalyses` (filename, session time, per-
 * severity finding counts, per-detector finding counts from real
 * `detector_ids`) - never a fabricated evaluation metric, and never
 * persisted beyond this tab's session (there is no backend analysis
 * history to read from - `POST /api/v1/analyze` is stateless, see
 * `routes_analyze.py`).
 */
export function EvaluationLatestAnalysis({ analyses }: EvaluationLatestAnalysisProps) {
  const latest = analyses[0];

  if (!latest) {
    return (
      <Card padding="sm">
        <WidgetHeader icon={AnalyzeIcon} title="Latest PCAP analysis" />
        <div className="mt-3">
          <EmptyState
            title="No capture analyzed yet"
            description="Nothing analyzed this session - analyze a capture to see its real findings here, alongside the built-in evaluation."
          />
        </div>
      </Card>
    );
  }

  const severityCounts = new Map<string, number>();
  for (const finding of latest.findings) {
    severityCounts.set(finding.severity, (severityCounts.get(finding.severity) ?? 0) + 1);
  }

  const detectorCounts = new Map<string, number>();
  for (const finding of latest.findings) {
    for (const detectorId of finding.detector_ids) {
      detectorCounts.set(detectorId, (detectorCounts.get(detectorId) ?? 0) + 1);
    }
  }
  const firedDetectors = Array.from(detectorCounts.keys()).sort();

  return (
    <Card padding="sm">
      <WidgetHeader icon={AnalyzeIcon} title="Latest PCAP analysis" />

      <p className="mt-3 break-all font-data text-xs text-text-primary">{latest.filename}</p>
      <p className="mt-0.5 text-[10px] text-text-muted">
        Analyzed {formatSessionTime(latest.analyzedAt)} this session
      </p>

      <div className="mt-3">
        <StatChip
          value={latest.findings.length}
          label={latest.findings.length === 1 ? "Finding" : "Findings"}
        />
      </div>

      {latest.findings.length > 0 && (
        <>
          <p className="mt-3 text-[10px] uppercase tracking-wide text-text-muted">
            By severity
          </p>
          <div className="mt-1.5 space-y-1">
            {SEVERITY_ORDER.filter((severity) => (severityCounts.get(severity) ?? 0) > 0).map(
              (severity) => (
                <div
                  key={severity}
                  className="flex items-center justify-between rounded-lg bg-surface-sunken px-2.5 py-1.5 text-xs"
                >
                  <span className="flex items-center gap-2">
                    <span
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${SEVERITY_DOT[severity]}`}
                      aria-hidden="true"
                    />
                    <span className="text-text-secondary">{SEVERITY_LABEL[severity]}</span>
                  </span>
                  <span className="font-data text-text-primary">
                    {severityCounts.get(severity) ?? 0}
                  </span>
                </div>
              ),
            )}
          </div>

          <p className="mt-3 text-[10px] uppercase tracking-wide text-text-muted">
            Detector activity
          </p>
          <div className="mt-1.5 space-y-1">
            {firedDetectors.map((detectorId) => (
              <div
                key={detectorId}
                className="flex items-center justify-between rounded-lg bg-surface-sunken px-2.5 py-1.5 text-xs"
              >
                <span className="truncate text-text-secondary">
                  {formatDetectorId(detectorId)}
                </span>
                <span className="font-data text-text-primary">
                  {detectorCounts.get(detectorId)}
                </span>
              </div>
            ))}
          </div>
        </>
      )}

      <div className="mt-3 flex gap-2.5 rounded-xl border border-state-warning/30 bg-state-warning/5 px-3 py-2.5">
        <AlertTriangleIcon className="h-4 w-4 shrink-0 text-state-warning" />
        <p className="text-xs text-text-secondary">
          <span className="font-medium text-state-warning">
            Precision / recall / F1: not available.
          </span>{" "}
          Ground truth was not provided for this capture, so classifier-quality
          metrics cannot be calculated for it - only the built-in labeled corpus
          supports that measurement.
        </p>
      </div>
    </Card>
  );
}