import { Card } from "../design-system/Card";
import { StatChip } from "../design-system/StatChip";
import { WidgetHeader } from "../design-system/WidgetHeader";
import { EvaluationIcon } from "../design-system/icons/EvaluationIcon";
import type { EvaluationReport } from "../api/types";

interface EvaluationContextProps {
  report: EvaluationReport;
}

/**
 * "What was evaluated" - derived entirely from the actual
 * `EvaluationReport` (case count, detector count via
 * `detector_metrics.length`), never a hardcoded corpus size. If the
 * built-in corpus grows or shrinks in a future backend change, this
 * updates automatically instead of drifting out of sync.
 *
 * Stage 29: renders the two stats via the shared `StatChip` (same
 * component Overview/Analyze use for their own real facts) instead of
 * a bespoke `dl` grid - one less one-off pattern, same underlying
 * numbers.
 */
export function EvaluationContext({ report }: EvaluationContextProps) {
  return (
    <Card padding="sm" className="flex h-full flex-col">
      <WidgetHeader icon={EvaluationIcon} title="Built-in labeled evaluation" />
      <div className="mt-3 grid grid-cols-2 gap-2.5">
        <StatChip value={report.case_count} label="Labeled cases" />
        <StatChip
          value={report.detector_metrics.length}
          label="Detectors evaluated"
        />
      </div>
      <p className="mt-3 text-xs text-text-secondary">
        Each detector is run against a fixed set of synthetic, ground-truth-labeled
        scenarios. A case labels which detector(s), if any, are expected to fire -
        every detector is measured against every case, including cases where it is
        expected to stay silent.
      </p>
    </Card>
  );
}