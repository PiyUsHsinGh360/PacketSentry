import type { PropsWithChildren, ReactNode } from "react";
import { AlertTriangleIcon } from "./icons/AlertTriangleIcon";

interface AlertProps {
  tone?: "warning" | "danger";
  title: string;
  action?: ReactNode;
  className?: string;
}

const toneStyles: Record<NonNullable<AlertProps["tone"]>, string> = {
  warning: "border-state-warning/30 bg-state-warning/5",
  danger: "border-state-danger/30 bg-state-danger/5",
};

const titleStyles: Record<NonNullable<AlertProps["tone"]>, string> = {
  warning: "text-state-warning",
  danger: "text-state-danger",
};

/**
 * Block-level message for an error or warning that needs more room
 * than `Badge` (a small inline pill) can give it - e.g. an
 * `ApiError`/`NetworkError` surfaced from `api/analyze.ts`. Renders
 * backend-provided text as plain text only, never as HTML - see
 * `Analyze.tsx` for why that matters (backend strings are untrusted
 * data as far as the DOM is concerned).
 */
export function Alert({
  tone = "danger",
  title,
  action,
  className = "",
  children,
}: PropsWithChildren<AlertProps>) {
  return (
    <div
      role="alert"
      className={`flex gap-3 rounded-xl border px-4 py-3 ${toneStyles[tone]} ${className}`}
    >
      <AlertTriangleIcon className={`h-5 w-5 shrink-0 ${titleStyles[tone]}`} />
      <div>
        <p className={`text-sm font-medium ${titleStyles[tone]}`}>{title}</p>
        {children && <p className="mt-1 text-sm text-text-secondary">{children}</p>}
        {action && <div className="mt-3">{action}</div>}
      </div>
    </div>
  );
}