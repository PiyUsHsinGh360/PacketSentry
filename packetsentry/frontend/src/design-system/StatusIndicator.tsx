type Status = "loading" | "connected" | "unavailable";

interface StatusIndicatorProps {
  status: Status;
  connectedLabel?: string;
  unavailableLabel?: string;
  loadingLabel?: string;
}

const dotStyles: Record<Status, string> = {
  loading: "bg-text-muted motion-safe:animate-pulse",
  connected: "bg-state-success",
  unavailable: "bg-state-danger",
};

const defaultLabels: Record<Status, string> = {
  loading: "Checking\u2026",
  connected: "Connected",
  unavailable: "Unavailable",
};

/**
 * Dot + text status indicator. Never color-only: the text label is
 * always rendered alongside the dot so status remains readable
 * without relying on color perception.
 */
export function StatusIndicator({
  status,
  connectedLabel,
  unavailableLabel,
  loadingLabel,
}: StatusIndicatorProps) {
  const labels: Record<Status, string> = {
    loading: loadingLabel ?? defaultLabels.loading,
    connected: connectedLabel ?? defaultLabels.connected,
    unavailable: unavailableLabel ?? defaultLabels.unavailable,
  };

  return (
    <div className="inline-flex items-center gap-2">
      <span
        className={`h-2 w-2 rounded-full ${dotStyles[status]}`}
        aria-hidden="true"
      />
      <span className="text-sm text-text-secondary">{labels[status]}</span>
    </div>
  );
}