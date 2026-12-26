interface SpinnerProps {
  label: string;
  className?: string;
}

/**
 * Small indeterminate loading indicator with a mandatory text label.
 * Deliberately NOT a progress bar - PacketSentry's backend does not
 * report real progress during analysis, so the UI never fabricates a
 * percentage. A single subtle rotating ring communicates "working" and
 * nothing more precise than that.
 */
export function Spinner({ label, className = "" }: SpinnerProps) {
  return (
    <div className={`inline-flex items-center gap-2.5 ${className}`} role="status">
      <span
        className="h-4 w-4 animate-spin rounded-full border-2 border-surface-border border-t-accent"
        aria-hidden="true"
      />
      <span className="text-sm text-text-secondary">{label}</span>
    </div>
  );
}
