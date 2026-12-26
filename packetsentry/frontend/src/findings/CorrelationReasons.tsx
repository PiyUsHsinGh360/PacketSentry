import type { CorrelationReason } from "../api/types";
import { formatSnakeCase } from "./formatting";

interface CorrelationReasonsProps {
  reasons: CorrelationReason[];
}

/**
 * Stage 22: the "why observations were correlated" step. The backend
 * (`app/correlation/correlator.py`) currently emits exactly three
 * `rule` values - confirmed by reading the source, not assumed -
 * each with an already-human-readable `detail` string the backend
 * itself built (e.g. "Shared flow key(s): tcp:10.0.0.5:443<->...").
 * `RULE_LABELS` gives those three a short heading; anything else
 * falls back to `formatSnakeCase` rather than silently hiding an
 * unrecognized future rule, so this never has to assume the rule set
 * is closed.
 *
 * A finding with a single, uncorrelated detection has
 * `correlation_reasons.length === 0` - the parent (`FindingDetails`)
 * omits this section entirely in that case rather than showing an
 * empty "why correlated" box, since `FindingOverview`'s own
 * `explanation` already covers that case explicitly (see the
 * backend's `_build_explanation` for `len(members) == 1`).
 */
const RULE_LABELS: Record<string, string> = {
  shared_flow_evidence: "Shared flow evidence",
  shared_packet_evidence: "Shared packet evidence",
  same_source_temporal_proximity: "Same source, close in time",
};

export function CorrelationReasons({ reasons }: CorrelationReasonsProps) {
  if (reasons.length === 0) return null;

  return (
    <div className="space-y-2 border-t border-surface-border pt-3">
      <h4 className="text-xs font-medium uppercase tracking-wide text-text-muted">
        Why these observations were grouped
      </h4>
      <ul className="space-y-2">
        {reasons.map((reason, index) => (
          <li
            key={`${reason.rule}-${index}`}
            className="panel-inset p-2.5 text-sm"
          >
            <p className="font-medium text-text-primary">
              {RULE_LABELS[reason.rule] ?? formatSnakeCase(reason.rule)}
            </p>
            <p className="mt-0.5 break-words font-data text-xs text-text-secondary">
              {reason.detail}
            </p>
          </li>
        ))}
      </ul>
    </div>
  );
}