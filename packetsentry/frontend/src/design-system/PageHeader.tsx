import type { ComponentType, ReactNode } from "react";
import { SectionHeader } from "./SectionHeader";
import type { IconProps } from "./icons/types";

interface PageHeaderProps {
  icon: ComponentType<IconProps>;
  /** Short uppercase label above the title, e.g. "Investigation workspace". */
  eyebrow: string;
  title: string;
  description?: string;
  /** Right-aligned slot, typically a `Button` (e.g. Findings' "Generate a report"). */
  action?: ReactNode;
}

/**
 * Stage 29: the one page-header layout used by all five top-level
 * views (Overview, Analyze, Findings, Reports, Evaluation) - an icon
 * chip + uppercase eyebrow + `SectionHeader size="xl"` title +
 * optional description + optional right-aligned action. Previously
 * each page hand-built this block slightly differently (some had no
 * eyebrow, some put the action inline with the title, some used
 * `SectionHeader`'s default "lg" size for what is really the page's
 * top-level heading) - consolidating it here means the whole
 * product's page-title hierarchy improves from one change, per the
 * Stage 29 master prompt's "prefer a shared design-system change over
 * page-specific patches" instruction. Purely presentational - no
 * page's actual content/data logic moves here.
 */
export function PageHeader({
  icon: Icon,
  eyebrow,
  title,
  description,
  action,
}: PageHeaderProps) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="flex min-w-0 items-start gap-3.5">
        <span className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-accent-violet/22 to-accent/12 text-accent-violet ring-1 ring-accent-violet/25">
          <Icon className="h-5 w-5" />
        </span>
        <div className="min-w-0">
          <p className="text-[11px] font-medium uppercase tracking-wider text-text-muted">
            {eyebrow}
          </p>
          <SectionHeader as="h1" size="xl" className="mt-0.5">
            {title}
          </SectionHeader>
          {description && (
            <p className="mt-1.5 max-w-2xl break-words text-sm text-text-secondary">
              {description}
            </p>
          )}
        </div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}
