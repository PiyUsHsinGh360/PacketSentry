import { PageContainer } from "../design-system/PageContainer";
import { PageHeader } from "../design-system/PageHeader";
import { Button } from "../design-system/Button";
import { DonutChart } from "../design-system/DonutChart";
import { UploadIcon } from "../design-system/icons/UploadIcon";
import { ReportsIcon } from "../design-system/icons/ReportsIcon";
import { OverviewIcon } from "../design-system/icons/OverviewIcon";
import { SEVERITY_ORDER } from "../findings/types";
import { SEVERITY_HEX, SEVERITY_LABEL } from "../findings/severityColors";
import { formatDetectorId, formatSessionTime } from "../findings/formatting";
import type { BackendState } from "../layout/TopBar";
import type { NavView } from "../layout/Sidebar";
import type { SessionAnalysis } from "../session/types";

interface OverviewProps {
  backend: BackendState;
  onNavigate: (view: NavView) => void;
  analyses: SessionAnalysis[];
}

const DETECTOR_IDS = [
  "port_scan",
  "dns_tunneling",
  "beaconing",
  "arp_spoofing",
  "brute_force",
  "suspicious_outbound",
] as const;

export function Overview({
  backend,
  onNavigate,
  analyses,
}: OverviewProps) {
  const allFindings = analyses.flatMap((analysis) => analysis.findings);
  const latest = analyses[0] ?? null;

  const severityCounts = new Map<string, number>();

  for (const finding of allFindings) {
    severityCounts.set(
      finding.severity,
      (severityCounts.get(finding.severity) ?? 0) + 1,
    );
  }

  const highestSeverity = SEVERITY_ORDER.find(
    (severity) => (severityCounts.get(severity) ?? 0) > 0,
  );

  const detectorCounts = new Map<string, number>();

  for (const finding of allFindings) {
    for (const detectorId of finding.detector_ids) {
      detectorCounts.set(
        detectorId,
        (detectorCounts.get(detectorId) ?? 0) + 1,
      );
    }
  }

  const activeDetectorIds = DETECTOR_IDS.filter(
    (id) => (detectorCounts.get(id) ?? 0) > 0,
  );

  const donutSegments = SEVERITY_ORDER.map((severity) => ({
    label: SEVERITY_LABEL[severity],
    value: severityCounts.get(severity) ?? 0,
    color: SEVERITY_HEX[severity],
  }));
  const peak = Math.max(1, ...detectorCounts.values());
  const metrics = [
    ["Findings", latest ? allFindings.length : "—"],
    ["Highest severity", highestSeverity ? SEVERITY_LABEL[highestSeverity] : "—"],
    ["Detectors triggered", latest ? activeDetectorIds.length + " / " + DETECTOR_IDS.length : "—"],
    ["Analysis time", latest ? formatSessionTime(latest.analyzedAt) : "—"],
  ] as const;

  return (
    <PageContainer>
      <div className="space-y-5">
        <PageHeader
          eyebrow="Investigation workspace"
          title="Overview"
          icon={OverviewIcon}
          description={latest ? "Latest capture · " + latest.filename : "Analyze a local PCAP or PCAPNG file to start an investigation."}
          action={
            <div className="flex flex-wrap gap-2">
              <Button variant="secondary" onClick={() => onNavigate("reports")}>
                <ReportsIcon className="h-4 w-4" /> Generate a report
              </Button>
              <Button onClick={() => onNavigate("analyze")}>
                <UploadIcon className="h-4 w-4" /> Analyze a capture
              </Button>
            </div>
          }
        />
        {backend.kind === "unavailable" && (
          <p role="alert" className="text-sm text-state-danger">Backend unavailable. Start the local API to analyze captures.</p>
        )}
        <section aria-label="Capture summary" className="grid grid-cols-2 overflow-hidden rounded-xl border border-surface-border bg-white shadow-panel lg:grid-cols-4">
          {metrics.map(([name, value], index) => (
            <div key={name} className="border-l border-surface-border/70 px-4 py-5 first:border-l-0 sm:px-6">
              <p className="text-xs font-medium text-text-muted">{name}</p>
              <p className="mt-2 text-xl font-semibold tabular-nums tracking-tight sm:text-2xl"
                style={{color: index === 1 && highestSeverity ? SEVERITY_HEX[highestSeverity] : undefined}}>
                {value}
              </p>
            </div>
          ))}
        </section>
        <div className="grid gap-5 lg:grid-cols-[1.5fr_1fr]">
          <section className="rounded-xl border border-surface-border bg-white p-5 shadow-panel sm:p-6">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-semibold">Detector activity</h2>
              <span className="text-xs text-text-muted">Findings</span>
            </div>
            <div className="mt-4 space-y-1">
              {DETECTOR_IDS.map(id => {
                const count = detectorCounts.get(id) ?? 0;
                return (
                  <button key={id} onClick={() => onNavigate("findings")}
                    className="focus-ring grid w-full grid-cols-[minmax(120px,32%)_1fr_2rem] items-center gap-3 rounded-md py-2 text-left text-xs hover:bg-surface sm:text-sm">
                    <span>{formatDetectorId(id).replace("Dns ", "DNS ").replace("Arp ", "ARP ")}</span>
                    <span className="h-2 overflow-hidden rounded-full bg-surface-sunken">
                      <span className="block h-full rounded-full bg-gradient-to-r from-accent to-accent-violet" style={{width: (100 * count / peak) + "%"}} />
                    </span>
                    <span className="text-right font-semibold tabular-nums">{latest ? count : "—"}</span>
                  </button>
                );
              })}
            </div>
            <p className="mt-4 text-xs text-text-muted">A correlated finding can appear under several detectors.</p>
          </section>
          <section className="flex flex-col rounded-xl border border-surface-border bg-white p-5 shadow-panel sm:p-6">
            <h2 className="font-semibold">Severity distribution</h2>
            <div className="flex flex-1 flex-wrap items-center justify-around gap-6 py-6">
              <DonutChart segments={donutSegments} size={148} centerValue={latest ? allFindings.length : "—"} centerLabel="Findings" />
              <ul className="min-w-[120px] flex-1 space-y-3">
                {donutSegments.map(item => (
                  <li key={item.label} className="flex items-center gap-2 text-sm">
                    <span className="h-2 w-2 rounded-full" style={{backgroundColor:item.color}} />
                    {item.label}<span className="ml-auto font-semibold">{latest ? item.value : "—"}</span>
                  </li>
                ))}
              </ul>
            </div>
            <Button variant="secondary" onClick={() => onNavigate("findings")}>View findings →</Button>
          </section>
        </div>
        <section className="overflow-hidden rounded-xl border border-surface-border bg-white shadow-panel">
          <h2 className="px-6 py-4 font-semibold">Latest analysis</h2>
          {latest && allFindings.length ? (
            [...allFindings].sort((a,b) => b.risk_score - a.risk_score).slice(0, 5).map(finding => (
              <button key={finding.finding_id} onClick={() => onNavigate("findings")}
                className="focus-ring flex w-full flex-wrap items-center gap-4 border-t border-surface-border/70 px-6 py-4 text-left text-sm hover:bg-surface">
                <span className="font-semibold" style={{color:SEVERITY_HEX[finding.severity]}}>{SEVERITY_LABEL[finding.severity]}</span>
                <span className="min-w-[10rem] flex-1 break-words">{finding.title}</span>
                <span className="font-medium">Priority {finding.risk_score}/100 →</span>
              </button>
            ))
          ) : (
            <p className="px-6 pb-5 text-sm text-text-muted">{latest ? "No findings returned for this capture." : "No capture selected."}</p>
          )}
        </section>
      </div>
    </PageContainer>
  );
}
