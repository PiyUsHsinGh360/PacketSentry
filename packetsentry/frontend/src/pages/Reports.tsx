import { useState } from "react";
import { Card } from "../design-system/Card";
import { Button } from "../design-system/Button";
import { Badge } from "../design-system/Badge";
import { PageContainer } from "../design-system/PageContainer";
import { PageHeader } from "../design-system/PageHeader";
import { WidgetHeader } from "../design-system/WidgetHeader";
import { WorkflowSteps } from "../design-system/WorkflowSteps";
import { Spinner } from "../design-system/Spinner";
import { Alert } from "../design-system/Alert";
import { VisuallyHiddenStatus } from "../design-system/VisuallyHiddenStatus";
import { ReportsIcon } from "../design-system/icons/ReportsIcon";
import { UploadIcon } from "../design-system/icons/UploadIcon";
import { CheckCircleIcon } from "../design-system/icons/CheckCircleIcon";
import { ReportFileInput } from "../reports/ReportFileInput";
import { ReportPreview } from "../reports/ReportPreview";
import { ReportActions } from "../reports/ReportActions";
import { generateReport } from "../api/report";
import { ApiError, NetworkError } from "../api/client";
import { formatFileSize } from "../format";

type ReportState =
  | { kind: "idle" }
  | { kind: "generating" }
  | { kind: "success"; blob: Blob; sourceFilename: string }
  | { kind: "error"; title: string; detail: string };

/**
 * Report generation entry point: select a capture, submit it to
 * `POST /api/v1/analyze/report`, and safely preview/download the
 * resulting HTML report.
 *
 * Mirrors `Analyze.tsx`'s `NetworkError`/`ApiError`/unknown error
 * branching exactly (same backend contract, same failure modes - see
 * `api/report.ts`), but is otherwise a distinct workflow: this page
 * generates and displays a REPORT, not findings, and - unlike
 * `Analyze.tsx`, whose input card stays visible after a result so the
 * next capture can be queued immediately - deliberately replaces the
 * generator with the generated report until "Generate another" is
 * pressed. A report is a single artifact meant to be reviewed/
 * downloaded before starting a new one, not a running list the way
 * findings are.
 *
 * Stage 24's session findings state (`App.tsx`'s `sessionAnalyses`) is
 * untouched by this page - a generated report is never added to it,
 * and this page reads nothing from it. Report state lives ENTIRELY
 * here, locally, exactly as long as this component stays mounted -
 * no persistence, no session-wide store, by design (see
 * `docs/PROJECT_STATE.md`'s Stage 25 entry). Navigating away from
 * Reports and back starts fresh, the same way `Analyze.tsx` already
 * behaves for its own result.
 */
export function Reports() {
  const [file, setFile] = useState<File | null>(null);
  const [state, setState] = useState<ReportState>({ kind: "idle" });

  function selectFile(next: File | null) {
    setFile(next);
    setState({ kind: "idle" });
  }

  async function handleGenerate() {
    if (!file) return;
    setState({ kind: "generating" });
    try {
      const blob = await generateReport(file);
      setState({ kind: "success", blob, sourceFilename: file.name });
    } catch (error) {
      if (error instanceof NetworkError) {
        setState({
          kind: "error",
          title: "Could not reach the backend",
          detail: "Make sure the PacketSentry backend is running, then try again.",
        });
      } else if (error instanceof ApiError) {
        setState({
          kind: "error",
          title: "Report could not be generated",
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

  function handleReset() {
    setFile(null);
    setState({ kind: "idle" });
  }

  const isGenerating = state.kind === "generating";

  return (
    <PageContainer>
      <div className="space-y-3">
        <PageHeader
          icon={ReportsIcon}
          eyebrow="Report generation"
          title="Reports"
          description="Generate a self-contained HTML investigation report for a capture - the same findings, evidence, and priority context as Analyze, formatted as one document you can review or share. Upload a PCAP/PCAPNG file below to generate one; nothing is saved after you leave this page."
        />

        {state.kind !== "success" && (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-4">
            <div className="flex flex-col lg:col-span-1">
              <Card padding="sm" className="flex h-full flex-col">
                <WidgetHeader icon={ReportsIcon} title="Workflow" />
                <div className="mt-3">
                  <WorkflowSteps
                    steps={[
                      { icon: UploadIcon, title: "Select a capture", done: !!file, active: !file },
                      { icon: ReportsIcon, title: "Generate report", active: isGenerating || !!file },
                      { icon: CheckCircleIcon, title: "Review and download" },
                    ]}
                  />
                </div>
              </Card>
            </div>

            <div className="flex flex-col lg:col-span-2">
              <Card className="flex flex-1 flex-col" padding="sm">
                <ReportFileInput file={file} onSelect={selectFile} disabled={isGenerating} />
                <div className="mt-3 flex items-center gap-3">
                  <Button
                    type="button"
                    onClick={handleGenerate}
                    disabled={!file || isGenerating}
                    aria-busy={isGenerating}
                  >
                    <ReportsIcon className="h-4 w-4" />
                    {isGenerating ? "Generating\u2026" : "Generate report"}
                  </Button>
                  {isGenerating && <Spinner label="Rendering investigation report\u2026" />}
                </div>
              </Card>
            </div>

            <div className="lg:col-span-1">
              <Card padding="sm" className="flex h-full flex-col">
                <WidgetHeader icon={ReportsIcon} title="Report contents" />
                <ul className="mt-3 space-y-2 text-xs text-text-secondary">
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
                    <span>Every finding with severity and priority</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
                    <span>Supporting evidence per finding</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-violet-bright" aria-hidden="true" />
                    <span>Self-contained HTML, no external assets</span>
                  </li>
                </ul>
              </Card>
            </div>
          </div>
        )}

        {state.kind === "error" && (
          <Alert tone="danger" title={state.title}>
            {state.detail}
          </Alert>
        )}

        {state.kind === "success" && (
          <div className="space-y-3">
            <Card padding="sm" className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex min-w-0 items-center gap-3">
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-state-success/12 text-state-success ring-1 ring-state-success/30">
                  <CheckCircleIcon className="h-4 w-4" />
                </span>
                <div className="min-w-0">
                  <p className="flex items-center gap-2 text-sm font-medium text-text-primary">
                    Report generated
                    <Badge tone="success" className="!py-0.5">
                      HTML
                    </Badge>
                  </p>
                  <p className="mt-0.5 break-words text-xs text-text-muted">
                    {state.sourceFilename} &middot; {formatFileSize(state.blob.size)}
                  </p>
                </div>
              </div>
              <ReportActions
                blob={state.blob}
                sourceFilename={state.sourceFilename}
                onReset={handleReset}
              />
            </Card>

            <div className="overflow-hidden rounded-2xl border border-surface-border/80 shadow-panel">
              <div className="flex items-center gap-2 border-b border-surface-border bg-surface-raised px-3.5 py-2">
                <span className="h-2.5 w-2.5 rounded-full bg-severity-critical/60" aria-hidden="true" />
                <span className="h-2.5 w-2.5 rounded-full bg-severity-medium/60" aria-hidden="true" />
                <span className="h-2.5 w-2.5 rounded-full bg-state-success/60" aria-hidden="true" />
                <p className="ml-2 truncate text-xs text-text-muted">
                  Report preview &middot; sandboxed, isolated from PacketSentry
                </p>
              </div>
              <ReportPreview blob={state.blob} filename={state.sourceFilename} />
            </div>
          </div>
        )}

        <VisuallyHiddenStatus
          message={state.kind === "success" ? "Report generated." : ""}
        />
      </div>
    </PageContainer>
  );
}