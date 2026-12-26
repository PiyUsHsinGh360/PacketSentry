import { useEffect, useState } from "react";
import { PageContainer } from "../design-system/PageContainer";
import { PageHeader } from "../design-system/PageHeader";
import { Spinner } from "../design-system/Spinner";
import { Alert } from "../design-system/Alert";
import { EmptyState } from "../design-system/EmptyState";
import { VisuallyHiddenStatus } from "../design-system/VisuallyHiddenStatus";
import { EvaluationIcon } from "../design-system/icons/EvaluationIcon";
import { fetchEvaluationReport } from "../api/evaluation";
import { ApiError, NetworkError } from "../api/client";
import type { EvaluationReport } from "../api/types";
import { EvaluationContext } from "../evaluation/EvaluationContext";
import { EvaluationLatestAnalysis } from "../evaluation/EvaluationLatestAnalysis";
import { EvaluationResults } from "../evaluation/EvaluationResults";
import { EvaluationMethodology } from "../evaluation/EvaluationMethodology";
import { EvaluationLimitations } from "../evaluation/EvaluationLimitations";
import type { SessionAnalysis } from "../session/types";

type EvaluationState =
  | { kind: "loading" }
  | { kind: "success"; report: EvaluationReport }
  | { kind: "error"; title: string; detail: string };

interface EvaluationProps {
  /**
   * Stage 24's in-memory `sessionAnalyses`, the same real,
   * frontend-session array `Overview`/`Findings` already read - never
   * a second, parallel state source. Used only to surface the latest
   * real capture's findings alongside the built-in evaluation; never
   * folded into precision/recall/F1, which stay sourced exclusively
   * from `fetchEvaluationReport()` below.
   */
  analyses: SessionAnalysis[];
}

/**
 * Stage 26: turns the Evaluation nav item from a `ComingSoon`
 * placeholder into a real, read-only detector-QA view backed by
 * `GET /api/v1/evaluation` - a thin HTTP adapter (Stage 26) over the
 * existing Stage 16 evaluation harness. No control here can change a
 * detector, threshold, or the evaluation corpus; this page only
 * renders what the backend already measured.
 *
 * Fetched once on mount (evaluation results are static measurements
 * of the current corpus/registry, not a live feed - Stage 26 brief:
 * "treat them as such", no polling, no manual refresh control).
 */
export function Evaluation({ analyses }: EvaluationProps) {
  const [state, setState] = useState<EvaluationState>({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;

    fetchEvaluationReport()
      .then((report) => {
        if (!cancelled) setState({ kind: "success", report });
      })
      .catch((error) => {
        if (cancelled) return;
        if (error instanceof NetworkError) {
          setState({
            kind: "error",
            title: "Could not reach the backend",
            detail: "Make sure the PacketSentry backend is running, then try again.",
          });
        } else if (error instanceof ApiError) {
          setState({
            kind: "error",
            title: "Evaluation report could not be loaded",
            detail: error.message,
          });
        } else {
          setState({
            kind: "error",
            title: "An unexpected error occurred",
            detail: "Please try again.",
          });
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <PageContainer>
      <div className="space-y-3">
        <PageHeader
          icon={EvaluationIcon}
          eyebrow="Engineering visibility"
          title="Evaluation"
          description="Built-in labeled evaluation - precision, recall, and F1 for each detector against a fixed corpus - shown alongside your latest real PCAP analysis. Read-only engineering QA visibility; nothing on this page changes any detector."
        />

        {state.kind === "loading" && (
          <Spinner label="Running the evaluation harness\u2026" />
        )}

        {state.kind === "error" && (
          <Alert tone="danger" title={state.title}>
            {state.detail}
          </Alert>
        )}

        {state.kind === "success" && state.report.detector_metrics.length === 0 && (
          <EmptyState
            title="No detectors evaluated"
            description="The evaluation harness returned no detector metrics - there are no registered detectors to measure against the labeled corpus."
          />
        )}

        {state.kind === "success" && state.report.detector_metrics.length > 0 && (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-4">
            <div className="flex min-w-0 flex-col gap-3 lg:col-span-1">
              <EvaluationContext report={state.report} />
              <EvaluationLatestAnalysis analyses={analyses} />
            </div>
            <div className="min-w-0 lg:col-span-2">
              <EvaluationResults detectorMetrics={state.report.detector_metrics} />
            </div>
            <div className="flex min-w-0 flex-col gap-3 lg:col-span-1">
              <EvaluationMethodology />
              <EvaluationLimitations />
            </div>
          </div>
        )}

        {/*
         * Stage 27: announces evaluation-report load completion - the
         * one transition `Spinner`'s `role=\"status\"` doesn't cover
         * once it unmounts. Error completion is already covered by
         * `Alert`'s own `role=\"alert\"` above.
         */}
        <VisuallyHiddenStatus
          message={state.kind === "success" ? "Evaluation results loaded." : ""}
        />
      </div>
    </PageContainer>
  );
}