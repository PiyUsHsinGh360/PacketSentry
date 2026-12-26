import type { Finding } from "../api/types";
import { formatObservedAtRange } from "./formatting";

interface FindingOverviewProps {
  finding: Finding;
}

/**
 * Stage 22: the "finding summary" step of the investigation flow -
 * everything Stage 18-21 already showed (explanation, priority score,
 * evidence confidence, detection count, detector list, primary host,
 * limitations), plus `observed_at_range` (typed since Stage 18 but
 * never rendered before this stage). All fields are read directly
 * from `Finding`; nothing here is computed or reworded into a
 * stronger claim.
 */
export function FindingOverview({ finding }: FindingOverviewProps) {
  return (
    <div className="space-y-3">
      <p className="text-sm text-text-secondary">{finding.explanation}</p>

      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 border-t border-surface-border pt-3 text-sm sm:grid-cols-4">
        <div>
          <dt className="text-xs text-text-muted">Priority score</dt>
          <dd className="font-data text-text-primary">{finding.risk_score} / 100</dd>
        </div>
        <div>
          <dt className="text-xs text-text-muted">Evidence confidence</dt>
          <dd className="text-text-primary">{finding.evidence_confidence}</dd>
        </div>
        <div>
          <dt className="text-xs text-text-muted">Detections</dt>
          <dd className="font-data text-text-primary">
            {finding.supporting_detection_count}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-text-muted">Detector(s)</dt>
          <dd className="break-words font-data text-text-primary">
            {finding.detector_ids.join(", ")}
          </dd>
        </div>
      </dl>

      <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-text-muted">
        {finding.primary_host && (
          <p className="break-words">
            Primary host:{" "}
            <span className="font-data text-text-secondary">{finding.primary_host}</span>
          </p>
        )}
        <p className="break-words">
          Observed:{" "}
          <span className="font-data text-text-secondary">
            {formatObservedAtRange(finding.observed_at_range)}
          </span>
        </p>
      </div>

      {finding.limitations.length > 0 && (
        <ul className="space-y-1 border-t border-surface-border pt-3 text-xs text-text-muted">
          {finding.limitations.map((limitation, index) => (
            <li key={`${finding.finding_id}-limitation-${index}`} className="break-words">
              &bull; {limitation}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
