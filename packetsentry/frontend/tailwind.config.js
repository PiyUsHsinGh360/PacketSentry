/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        surface: {
          DEFAULT: "#f3f6fa",
          sunken: "#eef3f8",
          raised: "#ffffff",
          elevated: "#e7eff7",
          border: "#cbd8e6",
        },
        text: {
          primary: "#132943",
          secondary: "#405771",
          muted: "#566d84",
          dim: "#536983",
        },
        accent: {
          DEFAULT: "#1663af",
          hover: "#134f92",
          violet: "#00766f",
          "violet-bright": "#00665f",
          "violet-pale": "#005954",
          fuchsia: "#086b85",
        },
        severity: {
          critical: "#b92246",
          high: "#b54512",
          medium: "#875904",
          low: "#1663af",
          info: "#53657a",
        },
        state: {
          success: "#007257",
          warning: "#875904",
          danger: "#b92246",
        },
      },
      borderRadius: {
        sm: "4px",
        DEFAULT: "8px",
        lg: "12px",
        xl: "16px",
      },
      boxShadow: {
        panel: "0 2px 5px #18395a08",
        "panel-hover": "0 5px 15px #18395a10",
        "glow-accent": "0 2px 4px #00665f24",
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