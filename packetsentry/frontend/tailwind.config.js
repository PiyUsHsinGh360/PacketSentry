/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      // PacketSentry design tokens (Stage 1 foundation).
      // These are intentionally restrained: one neutral surface scale,
      // one accent, a fixed severity scale that is never reused for
      // anything else in the product. See docs/UI_UX_SPEC.md.
      colors: {
        // Stage 31: re-tuned toward the reference SOC console's
        // near-black + deep-purple foundation (see docs/UI_UX_SPEC.md's
        // Stage 31 section) - darker page background, warmer purple-
        // tinted panel surfaces, still one neutral scale used
        // everywhere (never a second, competing surface palette).
        surface: {
          DEFAULT: "#0a0710", // page background (dark, purple-black)
          sunken: "#060409", // deepest well - inset panels, nested detail
          raised: "#151020", // card / panel surface
          elevated: "#1d1730", // hover / elevated surface
          border: "#2a2340",
        },
        text: {
          primary: "#f0eef5",
          secondary: "#a8a2ba",
          muted: "#6f6885",
          // Stage 31: reference token `--text-dim` (#4a4555) - the
          // dimmest tier, reserved for the smallest structural labels
          // (table column headers) where even `muted` reads too loud.
          dim: "#4a4555",
        },
        accent: {
          DEFAULT: "#4f8dfd",
          hover: "#6ea0ff",
          // Stage 29: a restrained second accent hue (violet) - used
          // sparingly, only in the atmosphere background and a few
          // gradient accents, never as a second competing "primary"
          // color. See docs/UI_UX_SPEC.md's Stage 29 section.
          violet: "#8b5cf6",
          // Stage 31: the reference's bright-purple + fuchsia pairing,
          // reserved the same way `violet` already was - the single
          // primary-action gradient and a handful of icon/active-state
          // accents, never a broad UI color.
          "violet-bright": "#a78bfa",
          // Stage 31: reference token `--purple-pale` (#c4b5fd) - used
          // only for the sidebar's hover-state icon color, matching
          // the reference's `.sidebar-btn:hover { color: #c4b5fd }`.
          "violet-pale": "#c4b5fd",
          fuchsia: "#d946ef",
        },
        severity: {
          critical: "#dc4a4a",
          high: "#e0813f",
          medium: "#dcb646",
          low: "#4f8dfd",
          info: "#6b7488",
        },
        state: {
          success: "#3fb27f",
          warning: "#dcb646",
          danger: "#dc4a4a",
        },
      },
      borderRadius: {
        sm: "4px",
        DEFAULT: "8px",
        lg: "12px",
        xl: "16px",
      },
      boxShadow: {
        // Stage 29: a soft, dark elevation shadow for panels - subtle
        // enough to read as depth rather than a decorative glow. Used
        // by `Card` in its default (non-interactive) state too, so
        // every panel in the product shares one shadow language.
        panel: "0 1px 2px rgba(0,0,0,0.4), 0 12px 32px -16px rgba(0,0,0,0.55)",
        "panel-hover":
          "0 2px 4px rgba(0,0,0,0.45), 0 20px 40px -16px rgba(0,0,0,0.6)",
        // A restrained accent-tinted glow, reserved for the primary
        // button and the one floating action affordance - never
        // applied broadly, per Stage 29's "premium workstation, not
        // gaming RGB" direction.
        "glow-accent": "0 0 0 1px rgba(139,92,246,0.35), 0 10px 28px -8px rgba(139,92,246,0.5)",
        // Stage 31: the reference's shell shadow - a deep, soft
        // elevation for the one outermost app-shell surface only.
        shell: "0 25px 80px rgba(0,0,0,0.6), 0 0 0 1px rgba(255,255,255,0.04) inset",
      },
      spacing: {
        // Extends Tailwind's default 4px-based scale; no custom
        // overrides needed yet - kept here as the documented home
        // for spacing decisions as the design system grows.
      },
      // Motion foundation (Stage 19). Named durations so timing can be
      // retuned once, project-wide, instead of hunting through
      // components for a hardcoded `150` - e.g. `duration-base`
      // instead of `duration-150`. Only `base` is actually used by any
      // component yet; `fast`/`slow` are established here as the
      // documented vocabulary for future use, per docs/UI_UX_SPEC.md.
      transitionDuration: {
        fast: "100ms",
        base: "150ms",
        slow: "250ms",
      },
      // A single, restrained page-transition primitive - see
      // `layout/AppShell.tsx`. Deliberately small (short duration,
      // 2px of motion): communicates "new view," not a decorative
      // effect. Applied only via the `motion-safe:` variant, so it
      // never runs for users who prefer reduced motion.
      keyframes: {
        "fade-in": {
          "0%": { opacity: "0", transform: "translateY(2px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        // Stage 29: an extremely slow, subtle drift for the background
        // atmosphere layer only (`.app-atmosphere` in index.css) - long
        // duration and tiny travel distance so it reads as "alive"
        // rather than distracting, and is skipped entirely for
        // `prefers-reduced-motion` via the existing global kill-switch.
        drift: {
          "0%, 100%": { transform: "translate3d(0, 0, 0)" },
          "50%": { transform: "translate3d(-1.5%, 1%, 0)" },
        },
      },
      animation: {
        "fade-in": "fade-in 150ms cubic-bezier(0.2, 0, 0, 1)",
        drift: "drift 40s ease-in-out infinite",
      },
      fontFamily: {
        sans: [
          "Inter",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "sans-serif",
        ],
        mono: [
          "JetBrains Mono",
          "SFMono-Regular",
          "Consolas",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};