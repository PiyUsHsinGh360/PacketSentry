import type { Finding } from "../api/types";
import { CorrelationReasons } from "./CorrelationReasons";
import { DetectionEvidence } from "./DetectionEvidence";
import { FindingContext } from "./FindingContext";
import { FindingOverview } from "./FindingOverview";

interface FindingDetailsProps {
  finding: Finding;
}

/**
 * Stage 22: the full investigation surface shown inside an expanded
 * `FindingCard`, in the order the master prompt's investigation flow
 * describes - "why it was detected" before "contributing detector
 * observations" before "available evidence/context":
 *
 *   FindingOverview       - what the finding is, at a glance
 *   CorrelationReasons     - why observations were grouped together
 *                            (omits itself when there's nothing to
 *                            explain - a single, uncorrelated
 *                            detection)
 *   DetectionEvidence      - each contributing detector's own
 *                            observation, with per-item technical
 *                            detail behind its own toggle
 *   FindingContext          - the deepest layer: the auditable
 *                            priority-score breakdown and aggregated
 *                            technical evidence, behind one toggle
 *
 * Each section is its own component specifically so a later change
 * to one (e.g. how correlation reasons are labeled) never touches
 * the others - the project's permanent component-editability
 * requirement.
 */
export function FindingDetails({ finding }: FindingDetailsProps) {
  return (
    <div className="space-y-3">
      <FindingOverview finding={finding} />
      <CorrelationReasons reasons={finding.correlation_reasons} />
      <DetectionEvidence detections={finding.detections} />
      <FindingContext finding={finding} />
    </div>
  );
}
