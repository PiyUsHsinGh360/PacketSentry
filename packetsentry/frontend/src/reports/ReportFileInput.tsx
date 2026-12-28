import { useRef, useState } from "react";
import type { DragEvent } from "react";
import { Button } from "../design-system/Button";
import { UploadIcon } from "../design-system/icons/UploadIcon";
import { formatFileSize } from "../format";

interface ReportFileInputProps {
  file: File | null;
  onSelect: (file: File | null) => void;
  /** Disabled while a report is being generated - prevents swapping the input file out from under an in-flight request. */
  disabled?: boolean;
}

/**
 * Stage 25: capture selection for the Reports workflow - deliberately
 * its own component, separate from `pages/Reports.tsx`'s generation/
 * state-machine logic, so the input control can be revised
 * independently of how generation, preview, or download work. Not
 * shared with `pages/Analyze.tsx`'s dropzone (which predates this and
 * has its own copy) - the two accept the identical `.pcap`/`.pcapng`
 * contract but exist for different actions (analyze vs. generate a
 * report), and forcing a shared abstraction between them now would
 * couple two pages that have no other reason to change together.
 *
 * No format validation happens here beyond the `accept` attribute
 * (itself just a picker hint, not enforcement) - the backend is the
 * sole authority on whether an uploaded file is a valid capture (see
 * `app/ingestion/validators.py`), exactly as `Analyze.tsx` already
 * assumes.
 */
export function ReportFileInput({ file, onSelect, disabled = false }: ReportFileInputProps) {
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);
    if (disabled) return;
    const dropped = event.dataTransfer.files[0];
    if (dropped) onSelect(dropped);
  }

  return (
    <div
      onDragOver={(event) => {
        event.preventDefault();
        if (!disabled) setIsDragging(true);
      }}
      onDragLeave={() => setIsDragging(false)}
      onDrop={handleDrop}
      className={`relative flex flex-1 flex-col items-center justify-center gap-3 overflow-hidden rounded-2xl border-2 border-dashed px-6 py-10 text-center transition-colors duration-base ${
        isDragging ? "border-accent-violet bg-accent-violet/8" : "border-surface-border bg-surface-sunken/40"
      }`}
    >
      {!isDragging && (
        <div aria-hidden="true" className="panel-glow pointer-events-none absolute inset-0" />
      )}
      <div className="relative flex flex-col items-center gap-3">
      {file ? (
        <>
          <span className="flex h-12 w-12 items-center justify-center rounded-full bg-state-success/12 text-state-success ring-1 ring-state-success/30">
            <UploadIcon className="h-6 w-6" />
          </span>
          <div className="w-full max-w-full space-y-1 text-center">
            <p className="break-words font-data text-sm font-medium text-text-primary">{file.name}</p>
            <p className="text-xs text-text-muted">{formatFileSize(file.size)}</p>
          </div>
        </>
      ) : (
        <>
          <span className="flex h-12 w-12 items-center justify-center rounded-full bg-gradient-to-br from-accent-violet/25 to-accent-fuchsia/15 text-accent-violet-bright ring-1 ring-accent-violet/25">
            <UploadIcon className="h-6 w-6" />
          </span>
          <p className="text-sm text-text-muted">
            Drag and drop a capture file here, or browse to select one.
          </p>
        </>
      )}

      <div className="flex items-center gap-3">
        <Button
          type="button"
          variant="secondary"
          onClick={() => fileInputRef.current?.click()}
          disabled={disabled}
        >
          {file ? "Choose a different file" : "Browse files"}
        </Button>
        {file && !disabled && (
          <Button type="button" variant="secondary" onClick={() => onSelect(null)}>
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
        disabled={disabled}
        onChange={(event) => onSelect(event.target.files?.[0] ?? null)}
      />
      </div>
    </div>
  );
}