import type { ComponentType } from "react";
import type { IconProps } from "./icons/types";

interface WorkflowStep {
  icon: ComponentType<IconProps>;
  title: string;
  active?: boolean;
  done?: boolean;
  onClick?: () => void;
}

interface WorkflowStepsProps {
  steps: WorkflowStep[];
  columns?: 1 | 2;
}

// Vertical/2-col workflow step list, shared across Overview/Analyze/Reports.
export function WorkflowSteps({ steps, columns = 1 }: WorkflowStepsProps) {
  return (
    <ol className={`grid gap-1.5 ${columns === 2 ? "grid-cols-2" : "grid-cols-1"}`}>
      {steps.map((step) => {
        const Icon = step.icon;
        const content = (
          <span className="flex items-center gap-2">
            <span
              className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full ${
                step.active
                  ? "bg-accent-violet/25 text-accent-violet-bright"
                  : step.done
                    ? "bg-state-success/15 text-state-success"
                    : "bg-accent-violet/15 text-accent-violet-bright"
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
            </span>
            <span className="text-xs text-text-secondary">{step.title}</span>
          </span>
        );
        return (
          <li key={step.title}>
            {step.onClick ? (
              <button
                type="button"
                onClick={step.onClick}
                className="focus-ring flex w-full items-center gap-2 rounded-xl bg-surface-sunken px-2.5 py-2 text-left transition-colors duration-base hover:bg-surface-elevated"
              >
                {content}
              </button>
            ) : (
              <div className="flex items-center gap-2 rounded-xl bg-surface-sunken px-2.5 py-2">
                {content}
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

export type { WorkflowStep };
