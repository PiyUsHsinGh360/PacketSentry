import { useEffect, useRef, useState } from "react";
import type { DragEvent } from "react";
import { Card } from "../design-system/Card";
import { Button } from "../design-system/Button";
import { Badge } from "../design-system/Badge";
import { PageContainer } from "../design-system/PageContainer";
import { PageHeader } from "../design-system/PageHeader";
import { WidgetHeader } from "../design-system/WidgetHeader";
import { StatChip } from "../design-system/StatChip";
import { Spinner } from "../design-system/Spinner";
import { Alert } from "../design-system/Alert";
import { WorkflowSteps } from "../design-system/WorkflowSteps";
import { VisuallyHiddenStatus } from "../design-system/VisuallyHiddenStatus";
import { AnalyzeIcon } from "../design-system/icons/AnalyzeIcon";
import { UploadIcon } from "../design-system/icons/UploadIcon";
import { CheckCircleIcon } from "../design-system/icons/CheckCircleIcon";
import { FindingsIcon } from "../design-system/icons/FindingsIcon";
import { FindingsList } from "../findings/FindingsList";
import { analyzeCapture } from "../api/analyze";
import { ApiError, NetworkError } from "../api/client";
import type { AnalyzeResponse } from "../api/types";
import type { SessionAnalysis } from "../session/types";
import type { NavView } from "../layout/Sidebar";
import { formatFileSize } from "../format";

type AnalyzeState =
  | { kind: "idle" }
  | { kind: "submitting" }
  | { kind: "success"; result: AnalyzeResponse }
  | { kind: "error"; title: string; detail: string };


interface AnalyzeProps {
  onSelectionChange: () => void;
  onAnalysisComplete?: (analysis: SessionAnalysis) => void;
  onNavigate?: (view: NavView) => void;
}

function isPartial(result: AnalyzeResponse) {
  return result.detector_errors.length > 0 || result.statistics.malformed_packets_skipped > 0;
}

export function Analyze({ onSelectionChange, onAnalysisComplete, onNavigate }: AnalyzeProps) {
  const [file, setFile] = useState<File | null>(null);
  const [state, setState] = useState<AnalyzeState>({ kind: "idle" });
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const request = useRef(0);
  useEffect(() => () => { request.current += 1; }, []);

  function selectFile(next: File | null) {
    request.current += 1;
    onSelectionChange();
    setFile(next);
    setState({ kind: "idle" });
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);
    const dropped = event.dataTransfer.files[0];
    if (dropped) selectFile(dropped);
  }

  async function handleAnalyze() {
    if (!file) return;
    const attempt = ++request.current;
    setState({ kind: "submitting" });
    try {
      const result = await analyzeCapture(file);
      if (attempt !== request.current) return;
      setState({ kind: "success", result });
      if (isPartial(result)) return;
      onAnalysisComplete?.({
        id: crypto.randomUUID(),
        filename: file.name,
        analyzedAt: new Date().toISOString(),
        findings: result.findings,
      });
    } catch (error) {
      if (attempt !== request.current) return;
      if (error instanceof NetworkError) {
        setState({
          kind: "error",
          title: "Could not reach the backend",
          detail:
            "Make sure the FORENSICQ backend is running, then try again.",
        });
      } else if (error instanceof ApiError) {
        setState({
          kind: "error",
          title: "Analysis could not be completed",
          detail: error.message,
        });
      } else {
        setState({
          kind: "error",
          title: "An unexpected error occurred",
          detail: "Please try again.",
        });
      }
    }
  }

  const isSubmitting = state.kind === "submitting";

  const stage: "ready" | "selected" | "analyzing" | "complete" | "error" =
    state.kind === "success"
      ? "complete"
      : state.kind === "error"
        ? "error"
        : state.kind === "submitting"
          ? "analyzing"
          : file
            ? "selected"
            : "ready";

  return (
    <PageContainer>
      <div className="space-y-3">
        <PageHeader
          icon={AnalyzeIcon}
          eyebrow="PCAP analysis"
          title="Analyze a capture"
          description="Upload a PCAP/PCAPNG file to run it through the detection engine. Processing happens locally on the backend; the file is never sent anywhere else."
        />

        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { key: "ready", label: "Select" },
              { key: "selected", label: "Selected" },
              { key: "analyzing", label: "Analyzing" },
              { key: "complete", label: "Results" },
            ] as const
          ).map((step, index) => {
            const order = ["ready", "selected", "analyzing", "complete"];
            const currentIndex = order.indexOf(stage === "error" ? "analyzing" : stage);
            const isDone = index < currentIndex || stage === "complete" && step.key !== "complete";
            const isActive = step.key === stage || (stage === "error" && step.key === "analyzing");
            return (
              <div key={step.key} className="flex items-center gap-1.5">
                <span
                  className={`flex items-center gap-1.5 rounded-[6px] border px-2 py-1 text-[10px] font-medium ${
                    stage === "error" && step.key === "analyzing"
                      ? "border-state-danger/40 bg-state-danger/10 text-state-danger"
                      : isActive
                        ? "border-accent-violet/40 bg-accent-violet/15 text-accent-violet-bright"
                        : isDone
                          ? "border-surface-border/60 bg-surface-elevated/40 text-text-secondary"
                          : "border-surface-border/40 bg-transparent text-text-muted"
                  }`}
                >
                  {step.label}
                </span>
                {index < 3 && (
                  <span className="h-px w-3 bg-surface-border/60" aria-hidden="true" />
                )}
              </div>
            );
          })}
        </div>

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-4">
          <div className="flex flex-col gap-3 lg:col-span-1">
            <Card padding="sm">
              <WidgetHeader icon={AnalyzeIcon} title="Workflow" />
              <div className="mt-3">
                <WorkflowSteps
                  steps={[
                    { icon: UploadIcon, title: "Select a capture", done: stage !== "ready", active: stage === "ready" },
                    { icon: AnalyzeIcon, title: "Run detection engine", done: stage === "complete", active: stage === "analyzing" || stage === "error" },
                    { icon: CheckCircleIcon, title: "Review results", done: false, active: stage === "complete" },
                  ]}
                />
              </div>
            </Card>

            <Card padding="sm">
              <WidgetHeader icon={AnalyzeIcon} title="Capture" />
              {file ? (
                <div className="mt-3 space-y-1">
                  <p className="break-words font-data text-xs text-text-primary">{file.name}</p>
                  <p className="text-[11px] text-text-muted">{formatFileSize(file.size)}</p>
                </div>
              ) : (
                <p className="mt-3 text-xs text-text-muted">No file selected yet.</p>
              )}
            </Card>
          </div>

          <div className="flex flex-col lg:col-span-2">
          <Card className="flex flex-1 flex-col" padding="sm">
          <div
            onDragOver={(event) => {
              event.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={`relative flex flex-1 flex-col items-center justify-center gap-3 overflow-hidden rounded-2xl border-2 border-dashed px-6 py-10 text-center transition-[border-color,background-color] duration-base ${
              isDragging
                ? "border-accent-violet bg-accent-violet/8"
                : "border-surface-border bg-surface-sunken/40"
            }`}
          >
            {!isDragging && (
              <div aria-hidden="true" className="panel-glow pointer-events-none absolute inset-0" />
            )}
            <div className="relative flex flex-col items-center gap-3">
            {file ? (
              <>
                <span className="flex h-12 w-12 items-center justify-center rounded-full bg-state-success/12 text-state-success ring-1 ring-state-success/30">
                  <CheckCircleIcon className="h-6 w-6" />
                </span>
                <div className="w-full max-w-full space-y-1 text-center">
                  <p className="break-words font-data text-sm font-medium text-text-primary">
                    {file.name}
                  </p>
                  <p className="text-xs text-text-muted">{formatFileSize(file.size)}</p>
                </div>
              </>
            ) : (
              <>
                <span className="flex h-12 w-12 items-center justify-center rounded-full bg-gradient-to-br from-accent-violet/25 to-accent-fuchsia/15 text-accent-violet-bright ring-1 ring-accent-violet/25">
                  <UploadIcon className="h-6 w-6" />
                </span>
                <div>
                  <p className="text-sm font-medium text-text-primary">
                    Drag and drop a capture file here
                  </p>
                  <p className="mt-1 text-xs text-text-muted">
                    or browse to select a .pcap / .pcapng file from disk
                  </p>
                </div>
              </>
            )}

            <div className="flex items-center gap-2.5">
              <Button
                type="button"
                variant="secondary"
                onClick={() => fileInputRef.current?.click()}
                disabled={isSubmitting}
              >
                {file ? "Choose a different file" : "Browse files"}
              </Button>
              {file && !isSubmitting && (
                <Button type="button" variant="secondary" onClick={() => selectFile(null)}>
                  Clear
                </Button>
              )}
            </div>

            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng"
              aria-label="Select a PCAP or PCAPNG capture file"
              className="focus-ring sr-only"
              onChange={(event) => {
                selectFile(event.target.files?.[0] ?? null);
                event.target.value = "";
              }}
            />
            </div>
          </div>

          <div className="mt-3 flex items-center gap-3">
            <Button
              type="button"
              onClick={handleAnalyze}
              disabled={!file || isSubmitting}
              aria-busy={isSubmitting}
            >
              <UploadIcon className="h-4 w-4" />
              {isSubmitting ? "Analyzing\u2026" : "Analyze capture"}
            </Button>
            {isSubmitting && <Spinner label="Running detection engine\u2026" />}
          </div>
        </Card>
        </div>

        <div className="lg:col-span-1">
        <Card padding="sm" className="flex h-full flex-col">
          <WidgetHeader icon={AnalyzeIcon} title="Analysis console" />
          <ul className="mt-3 space-y-2 text-xs text-text-secondary">
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
              <span>Accepts .pcap and .pcapng captures</span>
            </li>
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
              <span>Runs entirely offline on the local backend</span>
            </li>
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
              <span>All 6 detectors examine every capture</span>
            </li>
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
              <span>Findings carry evidence and a priority score</span>
            </li>
          </ul>
        </Card>
        </div>
        </div>

        {state.kind === "error" && (
          <Alert tone="danger" title={state.title}>
            {state.detail}
          </Alert>
        )}

        {state.kind === "success" && (
          <AnalysisResult result={state.result} onNavigate={onNavigate} />
        )}

        <VisuallyHiddenStatus
          message={
            state.kind === "success"
              ? `Analysis returned. ${state.result.statistics.finding_count} ${
                  state.result.statistics.finding_count === 1 ? "finding" : "findings"
                }.`
              : ""
          }
        />
      </div>
    </PageContainer>
  );
}

function AnalysisResult({
  result,
  onNavigate,
}: {
  result: AnalyzeResponse;
  onNavigate?: (view: NavView) => void;
}) {
  const { statistics, findings, detector_errors, filename, capture_format } = result;

  return (
    <div className="space-y-3">
      <Card padding="sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Badge tone={isPartial(result) ? "warning" : "success"}>
              {isPartial(result) ? "Partial results - available only on this page" : "Analysis complete"}
            </Badge>
            <span className="truncate font-data text-xs text-text-muted">
              {filename}
              {capture_format && <span className="text-text-muted"> &middot; {capture_format}</span>}
            </span>
          </div>
          {!isPartial(result) && onNavigate && statistics.finding_count > 0 && (
            <Button
              type="button"
              variant="secondary"
              onClick={() => onNavigate("findings")}
            >
              <FindingsIcon className="h-4 w-4" />
              View in Findings workspace
            </Button>
          )}
        </div>
        <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <StatChip value={statistics.total_packets_read} label="Packets read" />
          <StatChip value={statistics.flow_count} label="Flows" />
          <StatChip value={statistics.host_count} label="Hosts" />
          <StatChip value={statistics.finding_count} label="Findings" />
        </div>
        {statistics.malformed_packets_skipped > 0 && (
          <p className="mt-2.5 text-[11px] text-text-muted">
            {statistics.malformed_packets_skipped} malformed{" "}
            {statistics.malformed_packets_skipped === 1 ? "packet was" : "packets were"} skipped
            during parsing.
          </p>
        )}
      </Card>

      {detector_errors.length > 0 && (
        <Alert tone="warning" title="Some detectors did not complete">
          {detector_errors.length === 1
            ? "1 detector failed to complete and its results are unavailable for this analysis. Other detectors' findings are unaffected."
            : `${detector_errors.length} detectors failed to complete and their results are unavailable for this analysis. Other detectors' findings are unaffected.`}
        </Alert>
      )}

      <FindingsList findings={findings} />
    </div>
  );
}