import { useId, useState } from "react";
import type { RawDetection } from "../api/types";
import { Button } from "../design-system/Button";
import { ChevronDownIcon } from "../design-system/icons/ChevronDownIcon";
import {
  formatDetectorId,
  formatMetricValue,
  formatSnakeCase,
  formatTimestamp,
} from "./formatting";

interface DetectionEvidenceProps {
  detections: RawDetection[];
}

/**
 * Stage 22: the "contributing detector observations" step - one card
 * per `RawDetection`, using only fields that actually exist on it
 * (`detector_id`, `observed_at`, `affected_hosts`, `explanation`
 * always visible; `affected_flow_keys`, `evidence_packet_indices`,
 * `observed_metrics`, `triggering_conditions` behind each item's own
 * "Technical detail" toggle - the second disclosure level, never a
 * third). Nothing here infers an unsupported field or reinterprets a
 * detection as a stronger claim than its own `explanation` makes.
 */
export function DetectionEvidence({ detections }: DetectionEvidenceProps) {
  if (detections.length === 0) return null;

  return (
    <div className="space-y-2 border-t border-surface-border pt-3">
      <h4 className="text-xs font-medium uppercase tracking-wide text-text-muted">
        Contributing observations ({detections.length})
      </h4>
      <ul className="space-y-2">
        {detections.map((detection, index) => (
          <DetectionEvidenceItem
            key={`${detection.detector_id}-${index}`}
            detection={detection}
          />
        ))}
      </ul>
    </div>
  );
}

function DetectionEvidenceItem({ detection }: { detection: RawDetection }) {
  const [showTechnicalDetail, setShowTechnicalDetail] = useState(false);
  const detailId = useId();

  const hasTechnicalDetail =
    detection.affected_flow_keys.length > 0 ||
    detection.evidence_packet_indices.length > 0 ||
    Object.keys(detection.observed_metrics).length > 0 ||
    Object.keys(detection.triggering_conditions).length > 0;

  return (
    <li className="panel-inset p-2.5 text-sm">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="font-medium text-text-primary">
          {formatDetectorId(detection.detector_id)}
        </p>
        <p className="text-xs text-text-muted">
          {formatTimestamp(detection.observed_at)}
        </p>
      </div>

      <p className="mt-1 break-words text-sm text-text-secondary">
        {detection.explanation}
      </p>

      {detection.affected_hosts.length > 0 && (
        <p className="mt-1 break-words text-xs text-text-muted">
          Host(s):{" "}
          <span className="font-data text-text-secondary">
            {detection.affected_hosts.join(", ")}
          </span>
        </p>
      )}

      {hasTechnicalDetail && (
        <div className="mt-2">
          <Button
            type="button"
            variant="secondary"
            onClick={() => setShowTechnicalDetail((current) => !current)}
            aria-expanded={showTechnicalDetail}
            aria-controls={detailId}
            className="!px-2 !py-1 !text-xs"
          >
            Technical detail
            <ChevronDownIcon
              className={`h-3.5 w-3.5 transition-transform duration-base ${
                showTechnicalDetail ? "motion-safe:rotate-180" : ""
              }`}
            />
          </Button>

          {showTechnicalDetail && (
            <div id={detailId} className="mt-2 space-y-2 border-t border-surface-border pt-2">
              {detection.affected_flow_keys.length > 0 && (
                <p className="break-words text-xs text-text-muted">
                  Flow key(s):{" "}
                  <span className="font-data text-text-secondary">
                    {detection.affected_flow_keys.join(", ")}
                  </span>
                </p>
              )}
              {detection.evidence_packet_indices.length > 0 && (
                <p className="break-words text-xs text-text-muted">
                  Packet index/indices:{" "}
                  <span className="font-data text-text-secondary">
                    {detection.evidence_packet_indices.join(", ")}
                  </span>
                </p>
              )}
              {Object.keys(detection.observed_metrics).length > 0 && (
                <MetricList label="Observed metrics" metrics={detection.observed_metrics} />
              )}
              {Object.keys(detection.triggering_conditions).length > 0 && (
                <MetricList
                  label="Triggering conditions"
                  metrics={detection.triggering_conditions}
                />
              )}
            </div>
          )}
        </div>
      )}
    </li>
  );
}

/**
 * `observed_metrics`/`triggering_conditions` are detector-defined
 * `Record<string, unknown>` (see `api/types.ts`'s `RawDetection`) -
 * genuinely free-form, so this renders whatever keys are actually
 * present as a plain key/value list rather than assuming a fixed
 * shape. Every value goes through `formatMetricValue` (plain text via
 * JSX interpolation, never HTML).
 */
function MetricList({
  label,
  metrics,
}: {
  label: string;
  metrics: Record<string, unknown>;
}) {
  return (
    <div className="text-xs text-text-muted">
      <p className="mb-1">{label}:</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
        {Object.entries(metrics).map(([key, value]) => (
          <div key={key} className="contents">
            <dt className="min-w-0 break-words">{formatSnakeCase(key)}</dt>
            <dd className="min-w-0 break-words font-data text-text-secondary">
              {formatMetricValue(value)}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}