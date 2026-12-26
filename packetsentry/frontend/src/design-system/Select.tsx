import type { SelectHTMLAttributes } from "react";

interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  id: string;
}

/**
 * Stage 31: the one shared control behind every dropdown in the app
 * (`SeverityFilter`, `DetectorFilter`, `SortControl`) - previously
 * each carried its own copy of the same className string, so a
 * single visual change (radius, border, hover) meant editing three
 * files in lockstep. Now it lives here once.
 *
 * Deliberately still a native `<select>`, not a custom listbox -
 * fully keyboard/screen-reader accessible for free, no extra
 * dependency, consistent with the project's zero-new-dependency
 * constraint. `label` is always rendered as a visible `<label>`
 * (never `aria-label`-only), matching how all three current callers
 * already used it.
 *
 * Dimensions verified against the reference dashboard's own
 * `Select.css` (`.select-trigger`: `height: 32px`, `border-radius:
 * 10px`, `background: var(--bg-input)` = `rgba(255,255,255,0.05)`).
 */
export function Select({ label, id, className = "", children, ...rest }: SelectProps) {
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-[10px] uppercase tracking-wide text-text-muted">
        {label}
      </label>
      <select
        id={id}
        className={`focus-ring h-8 rounded-[10px] border border-white/[0.08] bg-white/5 px-2.5 text-xs text-text-primary transition-colors duration-base hover:border-white/[0.15] hover:bg-white/[0.07] ${className}`}
        {...rest}
      >
        {children}
      </select>
    </div>
  );
}
