interface VisuallyHiddenStatusProps {
  message: string;
}

/**
 * Stage 27: a persistent, visually-hidden `aria-live="polite"` region
 * for announcing meaningful asynchronous state transitions to
 * assistive technology - "analysis complete", "report generated",
 * "evaluation results loaded", and so on.
 *
 * This exists specifically for transitions `Alert` and `Spinner`
 * don't already cover: `Alert` renders with `role="alert"` (assertive,
 * announced on mount) and already covers every error state project-
 * wide, and `Spinner` renders with `role="status"` while an operation
 * is in progress - but a SUCCESSFUL result usually replaces the
 * spinner with a static result (a `Badge`, a table, a preview) that
 * has no live semantics of its own, so a screen reader user watching
 * a live region hears "working…" and then silence, never the
 * completion. Rendering this component with the current success
 * message (and clearing it once read) closes that gap without adding
 * a second, competing "working…" announcement.
 *
 * Deliberately a single shared component rather than one-off
 * `aria-live` divs scattered per page, so the announcement pattern -
 * `sr-only` + `role="status"` + `aria-live="polite"` - stays
 * consistent and independently editable in one place. An empty
 * `message` renders an empty (but present) live region, which
 * announces nothing - callers pass `""` for idle/non-transition
 * states rather than conditionally omitting the component, so the
 * live region itself is never unmounted and remounted (which can
 * cause some screen readers to miss the very next announcement).
 */
export function VisuallyHiddenStatus({ message }: VisuallyHiddenStatusProps) {
  return (
    <div role="status" aria-live="polite" className="sr-only">
      {message}
    </div>
  );
}
