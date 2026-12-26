import { useId, useState } from "react";
import type { Finding, RiskScoreBreakdown } from "../api/types";
import { Button } from "../design-system/Button";
import { ChevronDownIcon } from "../design-system/icons/ChevronDownIcon";
import { formatSnakeCase } from "./formatting";

interface FindingContextProps {
  finding: Finding;
}

const BREAKDOWN_LABELS: Record<keyof RiskScoreBreakdown, string> = {
  base_evidence_strength: "Base evidence strength",
  supporting_evidence_bonus: "Supporting evidence bonus",
  correlation_bonus: "Correlation bonus",
  scope_bonus: "Scope bonus",
  sustained_activity_bonus: "Sustained activity bonus",
  raw_total: "Raw total",
  clamped_score: "Clamped score (final)",
};

/**
 * Stage 22: the deepest, most technical layer of the investigation
 * view - the "confidence / priority context" step. Two things live
 * here, both genuinely low-level enough to warrant hiding behind one
 * extra click rather than showing by default (per the master
 * prompt's progressive-disclosure guidance):
 *
 * 1. `risk_score_breakdown` - every component that summed to
 *    `risk_score`, so the priority number is auditable rather than a
 *    black box (see `api/types.ts`'s docstring on
 *    `RiskScoreBreakdown`). Never relabeled as a percentage or
 *    probability - each component is exactly the number the backend
 *    computed.
 * 2. Finding-level aggregated evidence (`affected_hosts`,
 *    `affected_flow_keys`, `evidence_packet_indices` on `Finding`
 *    itself) - distinct from `DetectionEvidence`'s per-detection
 *    evidence, this is the union across every contributing detection.
 *    Shown in full, never truncated - long lists simply wrap
 *    (`break-words`) rather than losing any identifier.
 *
 * A single toggle covers both rather than two separate ones: neither
 * is needed to understand *why* the finding exists (that's
 * `FindingOverview` + `CorrelationReasons` + `DetectionEvidence`),
 * both are genuinely "go deeper" content, and one clearly-labeled
 * toggle is less clutter than two.
 */
export function FindingContext({ finding }: FindingContextProps) {
  const [expanded, setExpanded] = useState(false);
  const contextId = useId();

  const hasAggregatedEvidence =
    finding.affected_hosts.length > 0 ||
    finding.affected_flow_keys.length > 0 ||
    finding.evidence_packet_indices.length > 0;

  return (
    <div className="border-t border-surface-border pt-3">
      <Button
        type="button"
        variant="secondary"
        onClick={() => setExpanded((current) => !current)}
        aria-expanded={expanded}
        aria-controls={contextId}
        className="!px-2 !py-1 !text-xs"
      >
        Technical context &amp; priority breakdown
        <ChevronDownIcon
          className={`h-3.5 w-3.5 transition-transform duration-base ${
            expanded ? "motion-safe:rotate-180" : ""
          }`}
        />
      </Button>

      {expanded && (
        <div id={contextId} className="mt-3 space-y-3">
          <div>
            <h4 className="text-xs font-medium uppercase tracking-wide text-text-muted">
              Priority score breakdown
            </h4>
            <dl className="mt-1.5 grid grid-cols-2 gap-x-6 gap-y-1.5 text-sm sm:grid-cols-3">
              {(
                Object.entries(finding.risk_score_breakdown) as [
                  keyof RiskScoreBreakdown,
                  number,
                ][]
              ).map(([key, value]) => (
                <div key={key}>
                  <dt className="text-xs text-text-muted">{BREAKDOWN_LABELS[key]}</dt>
                  <dd className="font-data text-text-primary">{value}</dd>
                </div>
              ))}
            </dl>
          </div>

          {hasAggregatedEvidence && (
            <div className="space-y-1.5 text-xs text-text-muted">
              <h4 className="font-medium uppercase tracking-wide">
                Aggregated evidence (all contributing detections)
              </h4>
              {finding.affected_hosts.length > 0 && (
                <p className="break-words">
                  Host(s):{" "}
                  <span className="font-data text-text-secondary">
                    {finding.affected_hosts.join(", ")}
                  </span>
                </p>
              )}
              {finding.affected_flow_keys.length > 0 && (
                <p className="break-words">
                  Flow key(s):{" "}
                  <span className="font-data text-text-secondary">
                    {finding.affected_flow_keys.join(", ")}
                  </span>
                </p>
              )}
              {finding.evidence_packet_indices.length > 0 && (
                <p className="break-words">
                  Packet index/indices:{" "}
                  <span className="font-data text-text-secondary">
                    {finding.evidence_packet_indices.join(", ")}
                  </span>
                </p>
              )}
            </div>
          )}

          <p className="text-xs italic text-text-muted">
            {formatSnakeCase(finding.evidence_confidence)} evidence confidence
            reflects how direct and corroborated this evidence is, not the
            likelihood of malicious activity.
          </p>
        </div>
      )}
    </div>
  );
}
