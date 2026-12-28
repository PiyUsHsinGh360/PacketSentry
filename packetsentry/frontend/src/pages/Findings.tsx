import { useMemo } from "react";
import type { Finding } from "../api/types";
import { PageContainer } from "../design-system/PageContainer";
import { PageHeader } from "../design-system/PageHeader";
import { Card } from "../design-system/Card";
import { WidgetHeader } from "../design-system/WidgetHeader";
import { EmptyState } from "../design-system/EmptyState";
import { Button } from "../design-system/Button";
import { DonutChart } from "../design-system/DonutChart";
import { BarChart } from "../design-system/BarChart";
import { FindingsIcon } from "../design-system/icons/FindingsIcon";
import { ReportsIcon } from "../design-system/icons/ReportsIcon";
import { UploadIcon } from "../design-system/icons/UploadIcon";
import { AnalyzeIcon } from "../design-system/icons/AnalyzeIcon";
import { FindingsList } from "../findings/FindingsList";
import { AnalysisSourceList } from "../findings/AnalysisSourceList";
import { SEVERITY_ORDER } from "../findings/types";
import { SEVERITY_LABEL, SEVERITY_HEX } from "../findings/severityColors";
import { formatSessionTime, formatDetectorId } from "../findings/formatting";
import type { NavView } from "../layout/Sidebar";
import type { SessionAnalysis } from "../session/types";

interface FindingsProps {
  analyses: SessionAnalysis[];
  onNavigate: (view: NavView) => void;
}

const DETECTOR_BAR_COLORS = ["#8b5cf6", "#d946ef", "#4f8dfd", "#a78bfa", "#e0813f", "#3fb27f"];

// Real, fixed detector_id values from backend/app/detection/detectors/*.py.
const DETECTOR_IDS = [
  "port_scan",
  "dns_tunneling",
  "beaconing",
  "arp_spoofing",
  "brute_force",
  "suspicious_outbound",
];

export function Findings({ analyses, onNavigate }: FindingsProps) {
  const { allFindings, sourceLabels } = useMemo(() => {
    const labels = new Map<string, string>();
    const flattened: Finding[] = [];
    for (const analysis of analyses) {
      const label = `${analysis.filename} \u00b7 ${formatSessionTime(analysis.analyzedAt)}`;
      for (const finding of analysis.findings) {
        labels.set(finding.finding_id, label);
        flattened.push(finding);
      }
    }
    return { allFindings: flattened, sourceLabels: labels };
  }, [analyses]);

  const detectorCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const finding of allFindings) {
      for (const detectorId of finding.detector_ids) {
        counts.set(detectorId, (counts.get(detectorId) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [allFindings]);

  const severityCounts = useMemo(() => {
    const counts = new Map<Finding["severity"], number>();
    for (const finding of allFindings) {
      counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
    }
    return counts;
  }, [allFindings]);
  // Always all five severities - the donut/legend never disappears.
  const donutSegments = SEVERITY_ORDER.map((severity) => ({
    label: SEVERITY_LABEL[severity],
    value: severityCounts.get(severity) ?? 0,
    color: SEVERITY_HEX[severity],
  }));

  // Always all six detectors - the bar chart never disappears.
  const detectorCountMap = new Map(detectorCounts);
  const detectorBarData = DETECTOR_IDS.map((detectorId, index) => ({
    label: formatDetectorId(detectorId),
    value: detectorCountMap.get(detectorId) ?? 0,
    color: DETECTOR_BAR_COLORS[index],
  }));

  if (analyses.length === 0) {
    return (
      <PageContainer>
        <div className="space-y-4">
          <PageHeader
            icon={FindingsIcon}
            eyebrow="Investigation workspace"
            title="Findings"
          />
          <EmptyState
            title="No current analysis"
            description="Findings will appear here once you analyze a capture. Only the latest complete analysis is kept. Selecting another capture clears it."
            action={
              <Button type="button" onClick={() => onNavigate("analyze")}>
                Go to Analyze
              </Button>
            }
          />
        </div>
      </PageContainer>
    );
  }

  const sessionNote = "Only the latest complete analysis is shown. Selecting a file or refreshing clears it.";

  return (
    <PageContainer>
      <div className="space-y-5">
        <PageHeader
          icon={FindingsIcon}
          eyebrow="Investigation workspace"
          title="Findings"
          description={sessionNote}
          action={
            allFindings.length > 0 ? (
              <Button
                type="button"
                variant="secondary"
                onClick={() => onNavigate("reports")}
              >
                <ReportsIcon className="h-4 w-4" />
                Generate a report
              </Button>
            ) : undefined
          }
        />

        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-[minmax(220px,1fr)_minmax(0,2.65fr)_minmax(235px,1fr)]">
          <div className="min-w-0">
            <Card padding="sm">
              <WidgetHeader icon={UploadIcon} title="Analyzed captures" />
              <div className="mt-3">
                <AnalysisSourceList analyses={analyses} variant="stacked" />
              </div>
            </Card>
          </div>

          <div className="order-first xl:order-none min-w-0">
            {allFindings.length === 0 ? (
              <EmptyState
                title="No findings for this capture"
                description="The detectors returned no findings. Activity outside their coverage may still be present."
              />
            ) : (
              <FindingsList
                findings={allFindings}
                getSourceLabel={(finding) => sourceLabels.get(finding.finding_id)}
              />
            )}
          </div>

          <div className="flex flex-col gap-4">
            <Card padding="sm">
              <WidgetHeader icon={FindingsIcon} title="Findings by severity" />
              <div className="mt-3 flex items-center gap-3">
                <DonutChart
                  segments={donutSegments}
                  centerValue={allFindings.length}
                  centerLabel="findings"
                  size={88}
                />
                <ul className="flex-1 space-y-1">
                  {SEVERITY_ORDER.map((severity) => (
                    <li key={severity} className="flex items-center gap-2 text-[11px]">
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{ backgroundColor: SEVERITY_HEX[severity] }}
                        aria-hidden="true"
                      />
                      <span className="flex-1 truncate text-text-secondary">
                        {SEVERITY_LABEL[severity]}
                      </span>
                      <span className="font-data text-text-primary">
                        {severityCounts.get(severity) ?? 0}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
              {allFindings.length === 0 && (
                <p className="mt-2.5 text-center text-[10px] text-text-muted">
                  No findings recorded this session yet.
                </p>
              )}
            </Card>

            <Card padding="sm">
              <WidgetHeader icon={AnalyzeIcon} title="Findings by detector" />
              <div className="mt-3">
                <BarChart data={detectorBarData} height={100} />
              </div>
              {allFindings.length === 0 && (
                <p className="mt-2.5 text-center text-[10px] text-text-muted">
                  No findings yet - analyze a capture to populate this chart.
                </p>
              )}
            </Card>
          </div>
        </div>
      </div>
    </PageContainer>
  );
}