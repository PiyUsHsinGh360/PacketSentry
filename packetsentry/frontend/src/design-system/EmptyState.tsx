import type { PropsWithChildren, ReactNode } from "react";
import { SectionHeader } from "./SectionHeader";

interface EmptyStateProps {
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

/**
 * Consistent empty/neutral state: "no capture selected", "no findings
 * detected", "not yet available", etc. Deliberately plain - no icon
 * illustration, no decorative imagery - so an empty state never reads
 * as an error and never competes visually with real content. Compose
 * with `action` for a single follow-up control (e.g. a Button) when
 * one genuinely applies.
 */
export function EmptyState({
  title,
  description,
  action,
  className = "",
  children,
}: PropsWithChildren<EmptyStateProps>) {
  return (
    <div
      className={`flex flex-col items-start gap-2 rounded-2xl border border-dashed border-surface-border bg-surface-raised/40 px-6 py-8 ${className}`}
    >
      <SectionHeader as="p" size="sm">
        {title}
      </SectionHeader>
      {description && (
        <p className="max-w-xl text-sm text-text-muted">{description}</p>
      )}
      {children}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}