import { useId, useState } from "react";
import type { DetectorMetrics } from "../api/types";
import { Card } from "../design-system/Card";
import { SectionHeader } from "../design-system/SectionHeader";
import { WidgetHeader } from "../design-system/WidgetHeader";
import { Button } from "../design-system/Button";
import { EvaluationIcon } from "../design-system/icons/EvaluationIcon";
import { ChevronDownIcon } from "../design-system/icons/ChevronDownIcon";
import { formatDetectorId } from "../findings/formatting";
import { formatMetric } from "./formatting";

interface EvaluationResultsProps {
  detectorMetrics: DetectorMetrics[];
}

/**
 * Per-detector Precision/Recall/F1, sourced exactly as the backend
 * returned them (`evaluate_detectors()` - never recomputed here).
 * `null` metrics render as "N/A" (`formatMetric`), never a fabricated
 * "0%". A local, controlled horizontal-scroll container keeps a wide
 * table from ever overflowing the page itself (Stage 23's responsive
 * guarantee).
 *
 * These are QA measurements, not threat severity - deliberately
 * neutral styling throughout, never `SeverityBadge`'s
 * critical/high/medium/low tones.
 *
 * Stage 30: a compact per-detector F1 tile strip sits above the full
 * table - the same `metric.f1` value each row already shows, just
 * presented as a quick-scan dashboard widget row before the detailed
 * table. `null` F1 renders as "N/A" here too, same as the table.
 */
export function EvaluationResults({ detectorMetrics }: EvaluationResultsProps) {
  return (
    <div className="space-y-3">
      <Card padding="sm">
        <WidgetHeader icon={EvaluationIcon} title="F1 by detector" />
        <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-3 2xl:grid-cols-6">
          {detectorMetrics.map((metric) => (
            <div
              key={metric.detector_id}
              className="panel-inset px-2.5 py-2 text-center"
            >
              <p className="font-data text-base font-semibold text-text-primary">
                {formatMetric(metric.f1)}
              </p>
              <p className="mt-0.5 truncate text-[10px] uppercase tracking-wide text-text-muted">
                {formatDetectorId(metric.detector_id)}
              </p>
              {metric.f1 !== null && (
                <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-white/5">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-accent-violet to-accent-fuchsia"
                    style={{ width: `${Math.max(0, Math.min(100, metric.f1 * 100))}%` }}
                  />
                </div>
              )}
            </div>
          ))}
        </div>
      </Card>

      <Card padding="sm">
        <SectionHeader size="sm">Detector results</SectionHeader>
        {/*
         * Stage 31: table container verified against the reference's
         * own `IncidentTimeline.css` (`.incident-table`: dark inset
         * background, `--card-inner-radius`; header row: 9px dim
         * uppercase text; data rows: subtle 1px hairline borders,
         * faint hover highlight) - the closest reference pattern for
         * tabular per-row data, adapted from 3 columns to the
         * detector-metrics column set this page actually has.
         */}
        <div className="mt-3 overflow-hidden overflow-x-auto rounded-xl bg-surface-sunken">
          <table className="w-full min-w-[480px] border-collapse text-sm">
            <caption className="sr-only">
              Precision, recall, and F1 score for each evaluated detector
            </caption>
            <thead>
              <tr className="border-b border-white/[0.04] text-left text-[9px] uppercase tracking-wide text-text-dim">
                <th scope="col" className="px-3 py-2 font-normal">
                  Detector
                </th>
                <th scope="col" className="px-3 py-2 font-normal">
                  Precision
                </th>
                <th scope="col" className="px-3 py-2 font-normal">
                  Recall
                </th>
                <th scope="col" className="px-3 py-2 font-normal">
                  F1
                </th>
                <th scope="col" className="px-3 py-2 font-normal">
                  <span className="sr-only">Details</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {detectorMetrics.map((metric) => (
                <DetectorRow key={metric.detector_id} metric={metric} />
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

function DetectorRow({ metric }: { metric: DetectorMetrics }) {
  const [expanded, setExpanded] = useState(false);
  const detailId = useId();

  return (
    <>
      <tr className="border-b border-white/[0.03] transition-colors duration-base last:border-0 hover:bg-white/[0.02]">
        <td className="max-w-[16rem] break-words px-3 py-2 font-medium text-text-primary">
          {formatDetectorId(metric.detector_id)}
        </td>
        <td className="px-3 py-2 font-data text-text-secondary">
          {formatMetric(metric.precision)}
        </td>
        <td className="px-3 py-2 font-data text-text-secondary">
          {formatMetric(metric.recall)}
        </td>
        <td className="px-3 py-2 font-data text-text-secondary">
          {formatMetric(metric.f1)}
        </td>
        <td className="px-3 py-2 text-right">
          <Button
            type="button"
            variant="secondary"
            onClick={() => setExpanded((current) => !current)}
            aria-expanded={expanded}
            aria-controls={detailId}
            className="!rounded-lg !px-2 !py-1 !text-xs"
          >
            Counts
            <ChevronDownIcon
              className={`h-3.5 w-3.5 transition-transform duration-base ${
                expanded ? "motion-safe:rotate-180" : ""
              }`}
            />
          </Button>
        </td>
      </tr>
      {expanded && (
        <tr id={detailId} className="border-b border-white/[0.03] bg-white/[0.02] last:border-0">
          <td colSpan={5} className="px-3 py-3">
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs sm:grid-cols-4">
              <CountItem label="True positives" value={metric.true_positives} />
              <CountItem label="False positives" value={metric.false_positives} />
              <CountItem label="False negatives" value={metric.false_negatives} />
              <CountItem label="True negatives" value={metric.true_negatives} />
            </dl>
          </td>
        </tr>
      )}
    </>
  );
}

function CountItem({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <dt className="text-text-muted">{label}</dt>
      <dd className="mt-0.5 font-data text-text-secondary">{value}</dd>
    </div>
  );
}