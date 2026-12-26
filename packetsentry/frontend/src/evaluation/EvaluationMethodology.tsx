import { Card } from "../design-system/Card";
import { SectionHeader } from "../design-system/SectionHeader";

/**
 * Fixed, factual explanation of how these numbers are produced -
 * describes the actual backend implementation
 * (`app/evaluation/evaluator.py`), not a general/idealized
 * description of evaluation. Kept short by design (Stage 26 brief:
 * understandable in under a minute).
 */
export function EvaluationMethodology() {
  return (
    <Card padding="sm">
      <SectionHeader size="sm">Methodology</SectionHeader>
      <ul className="mt-2.5 space-y-1.5 text-xs text-text-secondary">
        <li>
          Each labeled case supplies a detector with the same input format it
          consumes at runtime, plus which detector(s) are expected to fire for it.
        </li>
        <li>
          Precision, recall, and F1 are computed per detector from how often it
          fired when expected, failed to fire when expected, or fired when it
          shouldn&apos;t have.
        </li>
        <li>
          This measures each detector&apos;s current, already-configured behavior -
          it does not tune, retrain, or otherwise change any detector.
        </li>
        <li>
          Results reflect only the current built-in labeled corpus shown above, not
          a live or continuously updated measurement.
        </li>
      </ul>
    </Card>
  );
}