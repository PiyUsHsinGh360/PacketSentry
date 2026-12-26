import { useEffect, useRef } from "react";
import type { ComponentType } from "react";
import { OverviewIcon } from "../design-system/icons/OverviewIcon";
import { AnalyzeIcon } from "../design-system/icons/AnalyzeIcon";
import { FindingsIcon } from "../design-system/icons/FindingsIcon";
import { ReportsIcon } from "../design-system/icons/ReportsIcon";
import { EvaluationIcon } from "../design-system/icons/EvaluationIcon";
import { CloseIcon } from "../design-system/icons/CloseIcon";
import type { IconProps } from "../design-system/icons/types";

export type NavView = "overview" | "analyze" | "findings" | "reports" | "evaluation";

interface NavItem {
  id: NavView;
  label: string;
  icon: ComponentType<IconProps>;
  /** Pages with no real content yet - Sidebar marks them, never hides them. */
  available: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", icon: OverviewIcon, available: true },
  { id: "analyze", label: "Analyze", icon: AnalyzeIcon, available: true },
  { id: "findings", label: "Findings", icon: FindingsIcon, available: true },
  { id: "reports", label: "Reports", icon: ReportsIcon, available: true },
  { id: "evaluation", label: "Evaluation", icon: EvaluationIcon, available: true },
];

/** DOM id shared with `TopBar`'s toggle button (`aria-controls`). */
export const SIDEBAR_ID = "primary-navigation";

interface SidebarProps {
  active: NavView;
  onNavigate: (view: NavView) => void;
  /**
   * Stage 23: whether the off-canvas drawer is open. Irrelevant at
   * `md` and above, where the sidebar is always visible as a
   * persistent, static column exactly as it was through Stage 22 -
   * this prop only governs the below-`md` drawer state.
   */
  open: boolean;
  onClose: () => void;
}

/**
 * Primary navigation. Stage 18 established the architecture for all
 * five in-app views (Overview / Analyze / Findings / Reports /
 * Evaluation); at the time only Overview and Analyze had real pages
 * behind them, and the rest rendered a generic "not yet available"
 * placeholder page. All five now have real implementations (Findings:
 * Stage 24, Reports: Stage 25, Evaluation: Stage 26), so every
 * `NavItem` below is `available: true` - the placeholder component
 * itself was removed in Stage 28 (confirmed unused: no remaining
 * import anywhere in `frontend/src`). The `available` flag and its
 * "Soon" badge stay in this component's contract for a future nav
 * item that genuinely has no page yet, not for decoration. No routing
 * library is introduced for this - navigation is plain lifted React
 * state (`App.tsx`), which is sufficient for five in-app views with no
 * deep-linking requirement yet; a URL router can be introduced later
 * without restructuring this component if deep-linking becomes a real
 * requirement.
 *
 * Stage 23: below the `md` breakpoint the same nav becomes an
 * off-canvas drawer (fixed position, slid off-screen via `transform`
 * when closed) instead of shrinking or disappearing - `AppShell`
 * owns the open/closed boolean and passes it down here plus to
 * `TopBar`'s toggle button, so exactly one source of truth decides
 * visibility. At `md` and above, `md:static md:translate-x-0`
 * override every mobile-state class unconditionally (standard
 * Tailwind responsive-variant behavior - a `lg:` utility always wins
 * over its unprefixed counterpart at that width, regardless of
 * `open`), so the persistent desktop sidebar is pixel-identical to
 * Stage 18-22's. Navigation items, icons, active state, and "Soon"
 * labels are all unchanged from prior stages.
 *
 * Stage 27 (drawer focus behavior): three additions, all contained to
 * this component so `AppShell`/`TopBar` need no new props:
 * 1. On open, focus moves to the drawer's own close button - an
 *    understandable, deliberate focus destination rather than leaving
 *    focus on the now-hidden `TopBar` toggle or letting it silently
 *    stay wherever it was.
 * 2. On close, focus returns to whatever element had it immediately
 *    before the drawer opened (`previouslyFocused` - in practice,
 *    `TopBar`'s toggle button, since that's the only way `open`
 *    becomes `true`) - so closing the drawer, by any method (Escape,
 *    backdrop click, the close button, or picking a nav item), never
 *    strands focus on a now off-screen element.
 * 3. While open, Tab/Shift+Tab are trapped to the drawer's own
 *    focusable elements (a small, dependency-free loop over
 *    `querySelectorAll`, not a focus-trap library) - focus can never
 *    silently leave the drawer into content sitting behind the
 *    backdrop. A no-op at `md`+, exactly like the Escape handler
 *    below, since `open` is only ever `true` below that breakpoint.
 */
export function Sidebar({ active, onNavigate, open, onClose }: SidebarProps) {
  const navRef = useRef<HTMLElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const previouslyFocused = useRef<HTMLElement | null>(null);

  // Escape closes the drawer, and Tab is trapped to the drawer's own
  // focusable elements - both no-ops at `md`+, where the drawer's
  // open/closed state has no visual effect (see the className below).
  useEffect(() => {
    if (!open) return;
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        onClose();
        return;
      }
      if (event.key !== "Tab" || !navRef.current) return;

      const focusable = navRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];

      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [open, onClose]);

  // Focus destination on open, restoration on close (see docstring).
  useEffect(() => {
    if (open) {
      previouslyFocused.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      closeButtonRef.current?.focus();
    } else {
      previouslyFocused.current?.focus();
    }
  }, [open]);

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-30 bg-black/50 md:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      {/*
       * Stage 31: at `md`+ this collapses to the reference's narrow
       * icon rail - icons only, active item marked by a solid
       * gradient tile (matching the reference's filled active-icon
       * treatment) plus a left accent bar, label available via
       * `title` (native tooltip) and `aria-label` for screen
       * readers. Below `md` it remains the full-width, labeled
       * off-canvas drawer from Stage 23 - an icon-only drawer would
       * lose legibility exactly where touch users need it most, so
       * only the persistent desktop rail gets the dense treatment.
       * (Widened from `lg` to `md` so the compact rail reliably
       * appears on real desktop/tablet-landscape widths, not just
       * the widest ones.)
       */}
      <nav
        ref={navRef}
        id={SIDEBAR_ID}
        aria-label="Primary"
        className={`fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 -translate-x-full flex-col gap-1 overflow-y-auto border-r border-surface-border/70 bg-surface-raised/90 px-3 py-5 backdrop-blur-md transition-transform duration-base md:static md:z-auto md:w-14 md:translate-x-0 md:items-center md:gap-0.5 md:overflow-y-visible md:border-r md:bg-[#0e0b14] md:px-0 md:pb-3 md:pt-1.5 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="mb-5 flex items-center justify-between px-2 md:hidden">
          <span className="text-[10px] font-medium uppercase tracking-wider text-text-muted">
            Workspace
          </span>
          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Close navigation"
            className="focus-ring rounded p-1 text-text-muted transition-colors duration-base hover:text-text-primary"
          >
            <CloseIcon className="h-4 w-4" />
          </button>
        </div>

        {NAV_ITEMS.map((item) => {
          const isActive = item.id === active;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              aria-current={isActive ? "page" : undefined}
              aria-label={item.label}
              title={item.label}
              className={`focus-ring group relative flex items-center justify-between rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-[background-color,color] duration-base active:scale-[0.98] md:h-10 md:w-10 md:justify-center md:rounded-[10px] md:p-0 ${
                isActive
                  ? "bg-gradient-to-r from-accent-violet/20 to-accent/10 text-text-primary md:bg-accent-violet/15 md:text-accent-violet-bright md:hover:bg-accent-violet/20"
                  : "text-text-secondary hover:bg-surface-elevated/70 hover:text-text-primary md:text-text-muted md:hover:bg-white/[0.04] md:hover:text-accent-violet-pale"
              }`}
            >
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-y-1.5 left-0 w-[3px] rounded-full bg-gradient-to-b from-accent-violet to-accent md:left-[-4px] md:top-1/2 md:inset-y-auto md:h-4 md:w-[3px] md:-translate-y-1/2 md:rounded-r-sm md:rounded-l-none md:bg-accent-violet-bright md:bg-none"
                />
              )}
              <span className="flex items-center gap-2.5 md:gap-0">
                <Icon className="h-4 w-4 shrink-0 md:h-[18px] md:w-[18px]" />
                <span className="md:sr-only">{item.label}</span>
              </span>
              {!item.available && (
                <span className="shrink-0 text-[10px] uppercase tracking-wide text-text-muted md:hidden">
                  Soon
                </span>
              )}
            </button>
          );
        })}
      </nav>
    </>
  );
}