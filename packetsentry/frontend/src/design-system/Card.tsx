import type { PropsWithChildren } from "react";

/**
 * Stage 30: the two panel densities used across the app. `"md"` is
 * the original page-section padding (`p-6`) - form containers, single
 * wide explanatory cards. `"sm"` (`p-4`) is for the denser
 * multi-panel dashboard grids introduced in Stage 30 (`Overview`'s
 * 3-up widget rows, `Findings`/`Analyze`'s two-column layout,
 * `EvaluationResults`' tile strip) - panels sized closer to their
 * content, not padded like a full page section.
 */
const PADDING_STYLES = {
  // Stage 31: matches the reference dashboard's verified WidgetCard.css
  // body padding (`14px 16px`) exactly, rather than the uniform 16px
  // this used to approximate it with.
  sm: "px-4 py-3.5",
  md: "p-6",
} as const;

type CardPadding = keyof typeof PADDING_STYLES;

interface CardProps {
  className?: string;
  /**
   * Stage 29: opts into a hover-lift treatment (subtle translate +
   * deeper shadow + accent-tinted border) for cards that represent a
   * single navigable/actionable unit - e.g. a detector entry, a
   * report action group. Off by default, since most cards (page
   * sections, form containers) aren't themselves an interactive
   * target and shouldn't visually invite a click that does nothing.
   * Entirely `motion-safe:`-gated, so it's a no-op under
   * `prefers-reduced-motion`.
   */
  interactive?: boolean;
  /**
   * Stage 30: panel padding density. Defaults to `"md"` (the
   * original `p-6`) so every pre-Stage-30 call site keeps its exact
   * current spacing unchanged. Pass `"sm"` for compact dashboard
   * panels - see `PADDING_STYLES` above.
   */
  padding?: CardPadding;
}

/**
 * Base surface container used throughout PacketSentry.
 *
 * Stage 29: elevated from a flat bordered rectangle into a layered
 * panel - a slightly translucent raised surface, a soft two-layer
 * `shadow-panel` for real depth (not a decorative glow), and `xl`
 * radius - while keeping the same restraint as before: no gradients,
 * no glassmorphism blur-everything, no neon border. `backdrop-blur-sm`
 * is applied only because the surface is translucent over the new
 * `.app-atmosphere` background layer (`AppShell.tsx`) - without it,
 * the atmosphere's soft blooms would show through legible body text
 * at full sharpness, which reads as a rendering glitch, not depth.
 */
export function Card({
  children,
  className = "",
  interactive = false,
  padding = "md",
}: PropsWithChildren<CardProps>) {
  return (
    <div
      className={`rounded-2xl border border-surface-border/70 bg-surface-raised/90 ${PADDING_STYLES[padding]} shadow-panel backdrop-blur-sm transition-[transform,box-shadow,border-color] duration-base ${
        interactive
          ? "motion-safe:hover:-translate-y-0.5 hover:border-accent/40 hover:shadow-panel-hover"
          : "hover:border-surface-border"
      } ${className}`}
    >
      {children}
    </div>
  );
}