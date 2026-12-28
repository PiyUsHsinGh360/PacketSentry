import { Button } from "../design-system/Button";

interface ReportActionsProps {
  blob: Blob;
  /** The originally-uploaded capture's filename - used only to derive a sensible download name; never displayed as if the backend supplied one. */
  sourceFilename: string;
  onReset: () => void;
}

/**
 * Turns the uploaded capture's name into a report filename, e.g.
 * `capture.pcap` -> `capture_report.html`. The backend response has
 * no `Content-Disposition` header and supplies no filename of its own
 * (see `api/report.ts`'s docstring) - this is frontend-invented
 * naming, not something the backend reported, and is always `.html`
 * since that is the only format `POST /api/v1/analyze/report` ever
 * returns.
 */
function deriveReportFilename(sourceFilename: string): string {
  const lastDot = sourceFilename.lastIndexOf(".");
  const base = lastDot > 0 ? sourceFilename.slice(0, lastDot) : sourceFilename;
  return `${base}_report.html`;
}

/**
 * Stage 25: the two actions available once a report has been
 * generated. Kept separate from `pages/Reports.tsx` so these can be
 * revised (labels, icons, button order) without touching the
 * generation state machine around them.
 *
 * Download uses a short-lived object URL created and revoked entirely
 * within the click handler - never stored in component state, so
 * there is nothing to leak or to clean up on unmount; this is
 * intentionally a different lifecycle from `ReportPreview`'s
 * longer-lived preview URL, which needs to persist across renders.
 */
export function ReportActions({ blob, sourceFilename, onReset }: ReportActionsProps) {
  function handleDownload() {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = deriveReportFilename(sourceFilename);
    document.body.appendChild(link);
    link.click();
    link.remove();
    // Deferred, not immediate: revoking synchronously right after
    // `click()` can race the browser's own download read of the blob
    // URL on some platforms. The object URL is still guaranteed to be
    // revoked - just after the current task, not before it starts.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-3">
      <Button type="button" onClick={handleDownload}>
        Download report
      </Button>
      <Button type="button" variant="secondary" onClick={onReset}>
        Generate another
      </Button>
    </div>
  );
}