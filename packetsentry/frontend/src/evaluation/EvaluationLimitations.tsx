import { Alert } from "../design-system/Alert";

export function EvaluationLimitations() {
  return (
    <Alert tone="warning" title="Read this before interpreting these numbers">
      The built-in labeled corpus is small and synthetic - it is a QA sanity-check
      for detector behavior during development, not a statistically representative
      benchmark. These results describe performance against the current corpus only
      and should not be read as a claim about production accuracy, real-world
      detection rate, or performance against traffic these cases don&apos;t cover.
    </Alert>
  );
}