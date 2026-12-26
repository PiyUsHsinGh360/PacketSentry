import type { PropsWithChildren } from "react";

/**
 * Consistent max-width, padding, and vertical rhythm for a page's
 * content. Every page renders inside this instead of inventing its
 * own layout.
 *
 * Stage 18: `min-h-screen`/background were removed from this
 * component - `AppShell` now owns full-viewport sizing and
 * background (sidebar + top bar + a scrollable content area), and
 * `PageContainer` renders inside that content area rather than as
 * the top-level wrapper it was in Stage 1's single-page layout.
 *
 * Stage 23: padding scales down below `sm` (narrow/mobile) rather
 * than staying fixed at the desktop value - `px-6 py-10` was already
 * safe (never a source of overflow, since it doesn't add a width
 * constraint), but felt disproportionately spacious once real
 * content is competing for room on a narrow viewport. `max-w-5xl`
 * itself is unchanged - it is only ever an upper bound.
 */
export function PageContainer({ children }: PropsWithChildren) {
  return (
    <div className="mx-auto max-w-5xl px-4 py-6 sm:px-6 sm:py-10">
      {children}
    </div>
  );
}
