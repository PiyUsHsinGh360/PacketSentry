/**
 * Stage 21/22: pure presentation-formatting helpers for the findings
 * workspace and investigation view. Every function here is a text
 * transform of a real backend-provided value - never a computed
 * interpretation, never an invented label, never a stronger claim
 * than the source data supports.
 */

/**
 * De-slugifies a lowercase/underscored backend identifier (e.g.
 * `"unique_destination_ports"`, `"arp_spoofing"`) into a readable
 * label (`"Unique destination ports"`, `"Arp spoofing"`). Used
 * anywhere the frontend shows a raw backend key/id that has no
 * `display_name` equivalent in the API contract (see `api/types.ts`).
 * The underlying value shown to the user is still exactly the
 * backend's own string, just de-slugified - this never invents a
 * label the data doesn't already carry.
 */
export function formatSnakeCase(value: string): string {
  return value
    .split("_")
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

/** Detector ids specifically (e.g. `"arp_spoofing"` -> `"Arp spoofing"`). */
export function formatDetectorId(detectorId: string): string {
  return formatSnakeCase(detectorId);
}

/**
 * `observed_at`/`observed_at_range` values are real epoch-second
 * timestamps taken from the CAPTURE data itself (see
 * `RawDetection.observed_at`'s docstring in `api/types.ts` / the
 * backend's `detector_base.py`) - never wall-clock "now". Rendered
 * via the browser's own `toLocaleString()`, which displays in the
 * viewer's local timezone - the normal, honest behavior of any
 * timestamp display, not an invented shift. Returns `null` as
 * "Not recorded" rather than a fabricated date.
 */
export function formatTimestamp(value: number | null): string {
  if (value === null) return "Not recorded";
  return new Date(value * 1000).toLocaleString();
}

/**
 * `observed_at_range` is a `[start, end]` tuple, either side
 * possibly `null` (see `api/types.ts`). Presents exactly what the
 * data says - a single instant when both ends match, a range when
 * they differ, and an honest "not recorded" when neither is present.
 * Never invents an event-by-event chronology from a range.
 */
export function formatObservedAtRange(
  range: [number | null, number | null],
): string {
  const [start, end] = range;
  if (start === null && end === null) return "Not recorded";
  if (start !== null && end !== null && start !== end) {
    return `${formatTimestamp(start)} \u2013 ${formatTimestamp(end)}`;
  }
  return formatTimestamp(start ?? end);
}

/**
 * Stage 24: formats an ISO timestamp `AnalyzeResponse` never returns
 * (see `session/types.ts` - `analyzedAt` is frontend-local session
 * metadata, not a backend value) as a short local clock time, e.g.
 * "2:41 PM". Deliberately separate from `formatTimestamp` above,
 * which formats capture-relative epoch-second data - mixing the two
 * would blur a real distinction this project is careful to keep:
 * "when this was captured" vs. "when this browser tab analyzed it".
 */
export function formatSessionTime(iso: string): string {
  return new Date(iso).toLocaleTimeString(undefined, {
    hour: "numeric",
    minute: "2-digit",
  });
}

/**
 * `observed_metrics`/`triggering_conditions` are free-form
 * `Record<string, unknown>` - each detector defines its own keys, so
 * this can't assume a shape (see `RawDetection`'s docstring in
 * `api/types.ts`). Renders any JSON-safe value as plain text: arrays
 * joined with commas, primitives via `String()`, anything else via
 * `JSON.stringify` - always plain text through JSX interpolation,
 * never HTML.
 */
export function formatMetricValue(value: unknown): string {
  if (Array.isArray(value)) {
    return value.map((item) => formatMetricValue(item)).join(", ");
  }
  if (value === null || value === undefined) return "\u2014";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}
