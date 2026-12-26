import { useState } from "react";
import type { PropsWithChildren } from "react";
import { Sidebar, type NavView } from "./Sidebar";
import { TopBar, type BackendState } from "./TopBar";

interface AppShellProps {
  active: NavView;
  onNavigate: (view: NavView) => void;
  backend: BackendState;
}

/**
 * Stable application shell: sidebar navigation + top context bar +
 * main content area. Every page renders inside this instead of
 * inventing its own top-level layout - the Stage 18 replacement for
 * `PageContainer`-only pages (Stage 1 had a single page, so it didn't
 * need a shell; Stage 18 introduces multiple views, so it does).
 * `PageContainer` is still used INSIDE the content area by individual
 * pages for consistent max-width/padding.
 *
 * Stage 19: the content wrapper is `key`-ed on `active`, so React
 * remounts it on every navigation, replaying the `fade-in` keyframe
 * (`tailwind.config.js`) fresh each time - a small, deliberate "new
 * view" cue rather than an instant, jarring swap. Gated entirely
 * behind the `motion-safe:` variant, so it simply never runs for
 * anyone with `prefers-reduced-motion` set - no fallback branch
 * needed, the page is identical either way, just without the motion.
 *
 * Stage 23: owns the single `navOpen` boolean for the below-`md`
 * off-canvas `Sidebar` drawer - the one piece of state `TopBar`'s
 * toggle button and `Sidebar` itself both need, so it lives here
 * rather than in either child or in `App.tsx` (which has no other
 * reason to know about it). Navigating to a different view also
 * closes the drawer, matching how an off-canvas mobile nav is
 * expected to behave; this has no effect at `md`+, where `Sidebar`
 * ignores `open` and stays persistently visible. `overflow-x-hidden`
 * on the outer wrapper is a deliberate, cheap safety net against any
 * transient horizontal overflow, on top of - not instead of - fixing
 * the actual overflow sources in each page/component.
 *
 * Stage 27: the very first element in the DOM is a keyboard-only
 * "Skip to main content" link (`sr-only` until focused, per the
 * project's existing `.focus-ring` treatment) targeting `#main-content`
 * below - a keyboard user landing on any page can bypass the top bar
 * and full nav in one Tab + Enter instead of tabbing through both on
 * every page load. `#main-content` itself carries `tabIndex={-1}` so
 * it is programmatically focusable (browsers do not focus a plain
 * `<main>` on anchor-jump by default) without being reachable by
 * sequential Tab navigation on its own (`tabIndex={-1}` never adds an
 * element to the natural tab order, only to focus-by-script/anchor).
 */
export function AppShell({
  active,
  onNavigate,
  backend,
  children,
}: PropsWithChildren<AppShellProps>) {
  const [navOpen, setNavOpen] = useState(false);

  function handleNavigate(view: NavView) {
    onNavigate(view);
    setNavOpen(false);
  }

  return (
    <div className="relative flex h-screen flex-col overflow-x-hidden bg-surface">
      {/*
       * Stage 29: the atmospheric background layer - fixed behind
       * every real panel (z-0, `aria-hidden`, `pointer-events-none`),
       * never between the user and interactive content. See
       * `.app-atmosphere` in `index.css` for the actual gradients;
       * `motion-safe:animate-drift` is the layer's only motion and is
       * a no-op under `prefers-reduced-motion`.
       */}
      <div
        aria-hidden="true"
        className="app-atmosphere pointer-events-none fixed inset-0 z-0 motion-safe:animate-drift"
      />

      <a
        href="#main-content"
        className="focus-ring sr-only rounded bg-surface-elevated px-4 py-2 text-sm font-medium text-text-primary focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50"
      >
        Skip to main content
      </a>

      <TopBar
        backend={backend}
        navOpen={navOpen}
        onToggleNav={() => setNavOpen((current) => !current)}
      />
      <div className="relative z-10 flex flex-1 overflow-hidden">
        <Sidebar
          active={active}
          onNavigate={handleNavigate}
          open={navOpen}
          onClose={() => setNavOpen(false)}
        />
        <main
          id="main-content"
          tabIndex={-1}
          className="flex-1 overflow-y-auto overflow-x-hidden focus:outline-none"
        >
          <div key={active} className="motion-safe:animate-fade-in">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}