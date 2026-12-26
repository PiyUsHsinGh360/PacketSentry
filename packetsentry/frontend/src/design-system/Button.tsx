import type { ButtonHTMLAttributes } from "react";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary";
}

// Stage 31: radius corrected to `rounded-xl` (12px) after verifying
// the reference dashboard's own primary CTA (`.bottombar-query-btn`:
// `border-radius: 12px`, exactly `--card-inner-radius`) - not the
// full pill shape an earlier pass here guessed at from the
// screenshot alone.
const baseStyles =
  "focus-ring inline-flex items-center justify-center gap-2 rounded-xl font-medium text-sm px-4 py-2 transition-[background-color,border-color,box-shadow,transform] duration-base disabled:opacity-40 disabled:cursor-not-allowed active:scale-[0.98]";

const variantStyles: Record<NonNullable<ButtonProps["variant"]>, string> = {
  // Stage 29: a restrained violet->blue gradient - the one place in
  // the product a gradient is used at all, reserved for the single
  // primary action per view, matching the reference's treatment of
  // its one purple CTA pill as a deliberately singular accent rather
  // than a color used throughout the UI.
  primary:
    "bg-gradient-to-r from-accent-violet to-accent-fuchsia text-white shadow-glow-accent hover:brightness-110 disabled:hover:brightness-100 disabled:shadow-none",
  secondary:
    "bg-surface-elevated/60 border border-surface-border text-text-primary backdrop-blur-sm hover:bg-surface-elevated hover:border-surface-border",
};

/** Reusable button. Variants only - no page builds its own button styling. */
export function Button({
  variant = "primary",
  className = "",
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      className={`${baseStyles} ${variantStyles[variant]} ${className}`}
      {...rest}
    >
      {children}
    </button>
  );
}