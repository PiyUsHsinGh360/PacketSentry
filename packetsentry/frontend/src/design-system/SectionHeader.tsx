import type { ElementType, PropsWithChildren } from "react";

interface SectionHeaderProps {
  /** Semantic element to render - decoupled from visual size. */
  as?: ElementType;
  /** "xl" = page title (via PageHeader). "lg" = major section title. "sm" = card/subsection heading. */
  size?: "xl" | "lg" | "sm";
  className?: string;
}

const sizeStyles: Record<NonNullable<SectionHeaderProps["size"]>, string> = {
  xl: "text-xl font-semibold tracking-tight text-text-primary sm:text-2xl",
  lg: "text-base font-medium text-text-primary",
  sm: "text-sm font-medium text-text-primary",
};

/**
 * Consolidates a heading style that had been copy-pasted verbatim
 * across `Overview.tsx`, `Analyze.tsx`, and `FindingCard.tsx` (Stage
 * 19 design audit). Purely typographic - no spacing/margin opinions,
 * so it drops into existing layouts without shifting anything.
 */
export function SectionHeader({
  as: Tag = "h2",
  size = "lg",
  className = "",
  children,
}: PropsWithChildren<SectionHeaderProps>) {
  return <Tag className={`${sizeStyles[size]} ${className}`}>{children}</Tag>;
}