import type { ComponentType, ReactNode } from "react";
import { Button } from "../design-system/Button";
import { DonutChart } from "../design-system/DonutChart";
import { Card } from "../design-system/Card";
import { UploadIcon } from "../design-system/icons/UploadIcon";
import { AnalyzeIcon } from "../design-system/icons/AnalyzeIcon";
import { FindingsIcon } from "../design-system/icons/FindingsIcon";
import { ReportsIcon } from "../design-system/icons/ReportsIcon";
import { OverviewIcon } from "../design-system/icons/OverviewIcon";
import { AlertTriangleIcon } from "../design-system/icons/AlertTriangleIcon";
import { ClockIcon } from "../design-system/icons/ClockIcon";
import { ChevronDownIcon } from "../design-system/icons/ChevronDownIcon";
import type { IconProps } from "../design-system/icons/types";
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

const DETECTOR_COLORS: Record<string, string> = {
  port_scan: "#6674a8",
  dns_tunneling: "#d946ef",
  beaconing: "#6674a8",
  arp_spoofing: "#9b7cff",
  brute_force: "#6674a8",
  suspicious_outbound: "#16c79a",
};

const DETECTOR_GLOW: Record<string, string> = {
  port_scan: "rgba(102,116,168,.16)",
  dns_tunneling: "rgba(217,70,239,.22)",
  beaconing: "rgba(102,116,168,.16)",
  arp_spoofing: "rgba(155,124,255,.22)",
  brute_force: "rgba(102,116,168,.16)",
  suspicious_outbound: "rgba(22,199,154,.20)",
};

interface MetricCardProps {
  icon: ComponentType<IconProps>;
  label: string;
  value: ReactNode;
  detail: string;
  accent?: string;
  spark?: "findings" | "severity" | "detectors" | "time";
}

function SparkBars({ accent = "#8b5cf6" }: { accent?: string }) {
  return (
    <div className="flex h-11 items-end gap-1 opacity-70" aria-hidden="true">
      {[14, 20, 12, 27, 18, 33, 24].map((height, index) => (
        <span
          key={index}
          className="w-[3px] rounded-t-full"
          style={{
            height,
            background: `linear-gradient(to top, ${accent}55, ${accent})`,
          }}
        />
      ))}
    </div>
  );
}

function SparkLine({ accent = "#8b5cf6" }: { accent?: string }) {
  return (
    <svg
      viewBox="0 0 92 42"
      className="h-11 w-24 opacity-80"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="overviewSpark" x1="0" x2="1">
          <stop offset="0%" stopColor={accent} stopOpacity=".15" />
          <stop offset="100%" stopColor={accent} stopOpacity=".9" />
        </linearGradient>
      </defs>
      <path
        d="M1 35 C10 32, 12 35, 18 27 S27 31, 34 21 S42 24, 48 18 S57 21, 63 12 S72 17, 77 8 S84 11, 91 2"
        fill="none"
        stroke="url(#overviewSpark)"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  );
}

function MetricCard({
  icon: Icon,
  label,
  value,
  detail,
  accent = "#9b7cff",
  spark,
}: MetricCardProps) {
  return (
    <div className="group relative min-h-[106px] overflow-hidden rounded-xl border border-white/[0.09] bg-[#0f0d1b]/95 px-4 py-3.5 shadow-[0_14px_35px_rgba(0,0,0,.22)] transition-all duration-300 hover:-translate-y-[1px] hover:border-violet-400/30 hover:bg-[#121021]">
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-px opacity-70"
        style={{
          background: `linear-gradient(90deg, transparent, ${accent}90, transparent)`,
        }}
      />
      <div
        className="pointer-events-none absolute -right-12 -top-16 h-32 w-32 rounded-full blur-3xl opacity-[.06]"
        style={{ backgroundColor: accent }}
      />

      <div className="flex h-full items-center gap-3">
        <div
          className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-white/[0.06]"
          style={{
            background: `linear-gradient(145deg, ${accent}20, rgba(255,255,255,.025))`,
            color: accent,
            boxShadow: `inset 0 0 22px ${accent}09`,
          }}
        >
          <Icon className="h-5 w-5" />
        </div>

        <div className="min-w-0 flex-1">
          <p className="text-[10px] font-medium uppercase tracking-[.13em] text-[#77728c]">
            {label}
          </p>

          <div className="mt-1.5 truncate font-data text-[27px] font-semibold leading-none tracking-[-0.03em] text-[#f5f2fb]">
            {value}
          </div>

          <p className="mt-2 truncate text-[10px] text-[#77728c]">
            {detail}
          </p>
        </div>

        {spark === "findings" && <SparkLine accent={accent} />}
        {spark === "severity" && <SparkBars accent="#ef4444" />}
        {spark === "detectors" && <SparkBars accent="#8b5cf6" />}
        {spark === "time" && (
          <div className="opacity-40">
            <div className="grid grid-cols-4 gap-1">
              {Array.from({ length: 16 }).map((_, index) => (
                <span
                  key={index}
                  className="h-1 w-1 rounded-full bg-violet-300"
                />
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

interface BarDatum {
  id: string;
  label: string;
  value: number;
  color: string;
}

function DetectionActivityChart({ data }: { data: BarDatum[] }) {
  const max = Math.max(5, ...data.map((item) => item.value));
  const ticks = [5, 4, 3, 2, 1, 0];

  return (
    <div className="relative h-[188px] w-full">
      <div className="absolute inset-0 flex flex-col justify-between pb-7 pt-2">
        {ticks.map((tick) => (
          <div
            key={tick}
            className="flex items-center gap-2"
          >
            <span className="w-3 shrink-0 text-right font-data text-[8px] text-[#5d586e]">
              {tick}
            </span>
            <div className="h-px flex-1 bg-white/[0.055]" />
          </div>
        ))}
      </div>

      <div className="absolute inset-x-7 bottom-7 top-3 flex items-end gap-5">
        {data.map((item) => {
          const percentage = item.value === 0 ? 0 : (item.value / max) * 100;

          return (
            <div
              key={item.id}
              className="group flex h-full flex-1 flex-col items-center justify-end"
            >
              <div className="relative flex w-full flex-1 items-end justify-center">
                {item.value > 0 && (
                  <span className="absolute bottom-[calc(100%-10px)] font-data text-[10px] text-[#bcb5d0]">
                    {item.value}
                  </span>
                )}

                <div
                  className="relative w-full max-w-[46px] overflow-hidden rounded-t-[5px] transition-all duration-500 ease-out group-hover:brightness-125"
                  style={{
                    height: `${Math.max(percentage, item.value > 0 ? 4 : 1)}%`,
                    background: `linear-gradient(to top, ${item.color}aa, ${item.color})`,
                    boxShadow:
                      item.value > 0
                        ? `0 -4px 18px ${item.color}35`
                        : "none",
                  }}
                >
                  {item.value > 0 && (
                    <span className="absolute inset-x-0 top-0 h-px bg-white/50" />
                  )}
                </div>
              </div>

              <span className="mt-3 max-w-full truncate text-center text-[9px] uppercase tracking-[.06em] text-[#696378]">
                {item.label}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`relative overflow-hidden rounded-xl border border-white/[0.085] bg-[#0e0c19]/95 shadow-[0_16px_45px_rgba(0,0,0,.2)] ${className}`}
    >
      <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-violet-500/25 to-transparent" />
      {children}
    </section>
  );
}

function PanelTitle({
  icon: Icon,
  title,
  subtitle,
  action,
}: {
  icon: ComponentType<IconProps>;
  title: string;
  subtitle?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-3">
      <div className="flex min-w-0 items-start gap-2.5">
        <span className="mt-0.5 text-violet-400">
          <Icon className="h-[17px] w-[17px]" />
        </span>
        <div className="min-w-0">
          <h2 className="text-[14px] font-medium tracking-[-0.01em] text-[#eeeaf7]">
            {title}
          </h2>
          {subtitle && (
            <p className="mt-0.5 text-[10px] text-[#696378]">{subtitle}</p>
          )}
        </div>
      </div>
      {action}
    </div>
  );
}

function DetectorCard({
  detectorId,
  count,
  active,
  onClick,
}: {
  detectorId: string;
  count: number;
  active: boolean;
  onClick: () => void;
}) {
  const color = DETECTOR_COLORS[detectorId];

  return (
    <button
      type="button"
      onClick={onClick}
      className="group relative flex h-[64px] items-center justify-between overflow-hidden rounded-xl border bg-[#0d0b18] px-4 text-left transition-all duration-300 hover:-translate-y-[1px] hover:bg-[#121022]"
      style={{
        borderColor: active ? `${color}70` : "rgba(255,255,255,.075)",
        boxShadow: active ? `inset 2px 0 0 ${color}` : "none",
      }}
    >
      <div
        className="pointer-events-none absolute -left-8 h-20 w-20 rounded-full blur-2xl opacity-0 transition-opacity duration-300 group-hover:opacity-30"
        style={{ backgroundColor: color }}
      />

      <div className="relative flex min-w-0 items-center gap-3">
        <span
          className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
          style={{
            backgroundColor: active ? DETECTOR_GLOW[detectorId] : "rgba(255,255,255,.035)",
          }}
        >
          <span
            className="h-2.5 w-2.5 rounded-full"
            style={{ backgroundColor: active ? color : "#464154" }}
          />
        </span>

        <span className="min-w-0">
          <span
            className={`block truncate text-[12px] font-medium ${
              active ? "text-[#eeeaf7]" : "text-[#747084]"
            }`}
          >
            {formatDetectorId(detectorId)}
          </span>
          <span className="mt-0.5 block text-[9px] text-[#5f5a70]">
            {active
              ? `${count} ${count === 1 ? "finding" : "findings"}`
              : "No activity"}
          </span>
        </span>
      </div>

      <ChevronDownIcon className="h-3.5 w-3.5 shrink-0 -rotate-90 text-[#575267] transition-transform duration-300 group-hover:translate-x-0.5 group-hover:text-[#aaa1c2]" />
    </button>
  );
}

function DetectorStatusRow({
  detectorId,
  active,
}: {
  detectorId: string;
  active: boolean;
}) {
  const color = DETECTOR_COLORS[detectorId];

  return (
    <div className="flex h-[36px] items-center justify-between rounded-lg border border-white/[0.045] bg-black/20 px-3">
      <span className="flex min-w-0 items-center gap-2.5">
        <span
          className="h-2 w-2 shrink-0 rounded-full"
          style={{
            backgroundColor: active ? color : "#4a4559",
            boxShadow: active ? `0 0 10px ${color}90` : "none",
          }}
        />
        <span className="truncate text-[10px] text-[#aaa3b9]">
          {formatDetectorId(detectorId)}
        </span>
      </span>

      <span
        className={`rounded-md px-2 py-1 text-[8px] font-semibold uppercase tracking-wide ${
          active
            ? "bg-violet-500 text-white shadow-[0_0_12px_rgba(139,92,246,.25)]"
            : "text-[#5f5a6e]"
        }`}
      >
        {active ? "Active" : "Idle"}
      </span>
    </div>
  );
}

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

  const barData: BarDatum[] = DETECTOR_IDS.map((detectorId) => ({
    id: detectorId,
    label: formatDetectorId(detectorId),
    value: detectorCounts.get(detectorId) ?? 0,
    color: DETECTOR_COLORS[detectorId],
  }));

  const totalDetectors = DETECTOR_IDS.length;
  const activeCount = activeDetectorIds.length;
  const coveragePercent =
    totalDetectors === 0
      ? 0
      : Math.round((activeCount / totalDetectors) * 100);

  return (
    <div className="relative min-h-[calc(100vh-56px)] overflow-hidden bg-[#070914] text-[#eeeaf7]">
      <style>
        {`
          @keyframes ps-fade-up {
            from { opacity: 0; transform: translateY(8px); }
            to { opacity: 1; transform: translateY(0); }
          }

          @keyframes ps-soft-pulse {
            0%, 100% { opacity: .45; }
            50% { opacity: .75; }
          }

          @keyframes ps-ring {
            from { transform: scale(.96); opacity: .55; }
            to { transform: scale(1); opacity: 1; }
          }

          .ps-enter {
            animation: ps-fade-up .55s cubic-bezier(.2,.7,.2,1) both;
          }

          .ps-delay-1 { animation-delay: .04s; }
          .ps-delay-2 { animation-delay: .08s; }
          .ps-delay-3 { animation-delay: .12s; }
          .ps-delay-4 { animation-delay: .16s; }

          @media (prefers-reduced-motion: reduce) {
            .ps-enter {
              animation: none;
            }
          }
        `}
      </style>

      <div className="pointer-events-none absolute inset-0 overflow-hidden">
        <div className="absolute -left-48 -top-40 h-[620px] w-[620px] rounded-full bg-violet-700/[0.07] blur-[130px]" />
        <div className="absolute right-[-180px] top-[-120px] h-[500px] w-[500px] rounded-full bg-fuchsia-700/[0.045] blur-[120px]" />

        <div
          className="absolute inset-0 opacity-[0.20]"
          style={{
            backgroundImage:
              "linear-gradient(rgba(139,92,246,.08) 1px, transparent 1px), linear-gradient(90deg, rgba(139,92,246,.08) 1px, transparent 1px)",
            backgroundSize: "44px 44px",
            maskImage:
              "linear-gradient(to bottom, black, transparent 78%)",
            WebkitMaskImage:
              "linear-gradient(to bottom, black, transparent 78%)",
          }}
        />

        <div className="absolute bottom-0 left-0 h-[330px] w-[440px] opacity-20">
          <svg viewBox="0 0 440 330" className="h-full w-full">
            <path
              d="M0 300 L80 245 L125 268 L190 188 L245 220 L318 122 L370 158 L440 65"
              fill="none"
              stroke="#7c3aed"
              strokeWidth="1"
            />
            <path
              d="M0 318 L78 273 L126 296 L190 215 L246 246 L320 147 L371 183 L440 91"
              fill="none"
              stroke="#4f46e5"
              strokeWidth="1"
              opacity=".5"
            />
            {[
              [80,245],
              [125,268],
              [190,188],
              [245,220],
              [318,122],
              [370,158],
            ].map(([cx, cy], index) => (
              <circle
                key={index}
                cx={cx}
                cy={cy}
                r="2"
                fill="#a855f7"
              />
            ))}
          </svg>
        </div>
      </div>

      <main className="relative mx-auto w-full max-w-[1450px] px-5 py-5 xl:px-6">
        <header className="ps-enter flex items-end justify-between gap-6 pb-4">
          <div className="flex min-w-0 items-center gap-4">
            <div className="hidden h-12 w-12 shrink-0 items-center justify-center rounded-full border border-violet-500/25 bg-violet-500/[0.07] text-violet-400 shadow-[0_0_28px_rgba(139,92,246,.08)] sm:flex">
              <OverviewIcon className="h-5 w-5" />
            </div>

            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[10px] font-medium uppercase tracking-[.13em] text-violet-300/70">
                <span className="h-1 w-1 rounded-full bg-violet-400" />
                Investigation workspace
                <span className="text-[#4f4a5d]">/</span>
                <span className="text-[#9b95a9]">Overview</span>
              </div>

              <h1 className="mt-1 text-[28px] font-semibold leading-none tracking-[-0.035em] text-[#f7f4fb]">
                Overview
              </h1>

              <p className="mt-2 text-[12px] text-[#77728a]">
                Local, offline PCAP threat detection and investigation.
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            <Button
              type="button"
              onClick={() => onNavigate("analyze")}
              className="h-10 rounded-xl px-5 shadow-[0_8px_28px_rgba(168,85,247,.25)]"
            >
              <UploadIcon className="h-4 w-4" />
              Analyze a capture
            </Button>

            <Button
              type="button"
              variant="secondary"
              onClick={() => onNavigate("reports")}
              className="h-10 rounded-xl border-white/[0.10] bg-[#111020]/80 px-5"
            >
              <ReportsIcon className="h-4 w-4" />
              Generate a report
            </Button>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-3">
          <div className="ps-enter ps-delay-1">
            <MetricCard
              icon={FindingsIcon}
              label="Total findings"
              value={allFindings.length}
              detail={
                analyses.length === 0
                  ? "No captures analyzed yet"
                  : `Across ${analyses.length} ${
                      analyses.length === 1 ? "capture" : "captures"
                    } this session`
              }
              accent="#a855f7"
              spark="findings"
            />
          </div>

          <div className="ps-enter ps-delay-2">
            <MetricCard
              icon={AlertTriangleIcon}
              label="Highest severity"
              value={
                highestSeverity ? (
                  <span
                    className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[14px] font-semibold uppercase tracking-wide"
                    style={{
                      color: SEVERITY_HEX[highestSeverity],
                      backgroundColor: `${SEVERITY_HEX[highestSeverity]}18`,
                      boxShadow: `inset 0 0 0 1px ${SEVERITY_HEX[highestSeverity]}35`,
                    }}
                  >
                    <AlertTriangleIcon className="h-3.5 w-3.5" />
                    {SEVERITY_LABEL[highestSeverity]}
                  </span>
                ) : (
                  <span className="text-[#77728a]">None</span>
                )
              }
              detail={
                highestSeverity
                  ? "Severity level detected"
                  : "No findings this session"
              }
              accent={highestSeverity ? SEVERITY_HEX[highestSeverity] : "#7d748f"}
              spark="severity"
            />
          </div>

          <div className="ps-enter ps-delay-3">
            <MetricCard
              icon={OverviewIcon}
              label="Detectors triggered"
              value={`${activeCount} / ${totalDetectors}`}
              detail={`${coveragePercent}% of detectors`}
              accent="#8b5cf6"
              spark="detectors"
            />
          </div>

          <div className="ps-enter ps-delay-4">
            <MetricCard
              icon={ClockIcon}
              label="Last analysis"
              value={latest ? formatSessionTime(latest.analyzedAt) : "—"}
              detail={
                latest
                  ? new Date(latest.analyzedAt).toLocaleDateString()
                  : "Nothing analyzed yet"
              }
              accent="#8b7cf6"
              spark="time"
            />
          </div>
        </div>

        <div className="mt-3 grid grid-cols-[minmax(0,2.15fr)_minmax(240px,.9fr)_minmax(250px,1fr)] gap-3">
          <Panel className="ps-enter ps-delay-1 h-[276px] p-4">
            <PanelTitle
              icon={AnalyzeIcon}
              title="Detection Activity"
              subtitle="Detections by detector across this capture"
              action={
                <button
                  type="button"
                  className="flex h-9 items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.025] px-3 text-[10px] text-[#b3adbf] transition-colors hover:bg-white/[0.05] hover:text-white"
                >
                  Findings
                  <ChevronDownIcon className="h-3 w-3" />
                </button>
              }
            />

            <div className="mt-3">
              <DetectionActivityChart data={barData} />
            </div>

            {allFindings.length === 0 && (
              <p className="absolute bottom-3 left-0 right-0 text-center text-[9px] text-[#5f596d]">
                No findings yet — analyze a capture to populate detection activity.
              </p>
            )}
          </Panel>

          <Panel className="ps-enter ps-delay-2 h-[276px] p-4">
            <PanelTitle
              icon={OverviewIcon}
              title="Detection Coverage"
            />

            <div className="mt-2 flex items-center justify-center gap-4">
              <div className="relative">
                <div className="absolute inset-[-7px] rounded-full border border-violet-500/[0.08]" />
                <DonutChart
                  segments={[
                    {
                      label: "Active",
                      value: activeCount,
                      color: "#8b5cf6",
                    },
                    {
                      label: "Idle",
                      value: totalDetectors - activeCount,
                      color: "#2b2740",
                    },
                  ]}
                  centerValue={`${activeCount}/${totalDetectors}`}
                  centerLabel="detectors"
                  size={150}
                />
              </div>

              <div className="space-y-3">
                <div className="flex items-center gap-2 text-[10px] text-[#aaa3b9]">
                  <span className="h-2.5 w-2.5 rounded-full bg-violet-400" />
                  {activeCount} Active
                </div>

                <div className="flex items-center gap-2 text-[10px] text-[#777185]">
                  <span className="h-2.5 w-2.5 rounded-full bg-[#38324f]" />
                  {totalDetectors - activeCount} Idle
                </div>
              </div>
            </div>

            <div className="mt-2">
              <div className="mb-1.5 flex justify-between text-[8px] uppercase tracking-[.1em] text-[#5e586d]">
                <span>Coverage</span>
                <span>{coveragePercent}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-[#242036]">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-violet-600 to-fuchsia-500 transition-all duration-700"
                  style={{ width: `${coveragePercent}%` }}
                />
              </div>
            </div>

            <p className="mt-3 text-[9px] text-[#686176]">
              {activeCount} of {totalDetectors} detectors triggered on this capture.
            </p>
          </Panel>

          <Panel className="ps-enter ps-delay-3 h-[276px] p-4">
            <PanelTitle
              icon={FindingsIcon}
              title="Findings by Severity"
            />

            <div className="mt-2 flex items-center justify-center gap-5">
              <DonutChart
                segments={donutSegments}
                centerValue={allFindings.length}
                centerLabel="findings"
                size={125}
              />

              <div className="min-w-[112px] space-y-2">
                {SEVERITY_ORDER.map((severity) => (
                  <div
                    key={severity}
                    className="flex items-center gap-2 text-[10px]"
                  >
                    <span
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                      style={{
                        backgroundColor: SEVERITY_HEX[severity],
                        boxShadow:
                          (severityCounts.get(severity) ?? 0) > 0
                            ? `0 0 8px ${SEVERITY_HEX[severity]}55`
                            : "none",
                      }}
                    />

                    <span className="flex-1 truncate text-[#a7a0b5]">
                      {SEVERITY_LABEL[severity]}
                    </span>

                    <span className="font-data text-[#ddd7e8]">
                      {severityCounts.get(severity) ?? 0}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between border-t border-white/[0.06] pt-2 text-[8px] uppercase tracking-[.1em] text-[#5f596d]">
              <span>Session findings</span>
              <span>{allFindings.length}</span>
            </div>
          </Panel>
        </div>

        <div className="mt-3 grid grid-cols-[minmax(0,2.15fr)_minmax(280px,.9fr)] gap-3">
          <Panel className="ps-enter ps-delay-2 min-h-[238px] p-4">
            <PanelTitle
              icon={OverviewIcon}
              title="Active Detectors"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate("findings")}
                  className="text-[9px] text-[#777087] transition-colors hover:text-violet-300"
                >
                  View findings
                </button>
              }
            />

            <div className="mt-3 grid grid-cols-3 gap-2.5">
              {DETECTOR_IDS.map((detectorId) => (
                <DetectorCard
                  key={detectorId}
                  detectorId={detectorId}
                  count={detectorCounts.get(detectorId) ?? 0}
                  active={activeDetectorIds.includes(detectorId)}
                  onClick={() => onNavigate("findings")}
                />
              ))}
            </div>
          </Panel>

          <Panel className="ps-enter ps-delay-3 min-h-[238px] p-4">
            <PanelTitle
              icon={OverviewIcon}
              title="Detector Status"
              action={
                <span className="font-data text-[8px] text-[#625c70]">
                  {activeCount}/{totalDetectors}
                </span>
              }
            />

            <div className="mt-3 grid gap-1.5">
              {DETECTOR_IDS.map((detectorId) => (
                <DetectorStatusRow
                  key={detectorId}
                  detectorId={detectorId}
                  active={activeDetectorIds.includes(detectorId)}
                />
              ))}
            </div>

            <div className="mt-2 flex items-center gap-3">
              <span className="text-[8px] text-[#686176]">
                {activeCount} / {totalDetectors} active
              </span>
              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#242036]">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-violet-600 to-fuchsia-500"
                  style={{ width: `${coveragePercent}%` }}
                />
              </div>
            </div>
          </Panel>
        </div>

        <div className="mt-3">
          {latest ? (
            <div className="group relative flex min-h-[92px] items-center justify-between gap-5 overflow-hidden rounded-xl border border-violet-500/35 bg-gradient-to-r from-[#111027] via-[#111021] to-[#151026] px-5 shadow-[0_16px_40px_rgba(0,0,0,.25)]">
              <div className="pointer-events-none absolute inset-y-0 left-0 w-1 bg-gradient-to-b from-violet-500 to-fuchsia-500" />
              <div className="pointer-events-none absolute right-0 top-0 h-full w-1/3 bg-gradient-to-l from-violet-500/[0.05] to-transparent" />

              <div className="relative flex min-w-0 items-center gap-4">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-violet-500/25 bg-violet-500/[0.10] text-violet-400">
                  <FindingsIcon className="h-6 w-6" />
                </div>

                <div className="min-w-0">
                  <p className="text-[9px] font-medium uppercase tracking-[.13em] text-[#777087]">
                    Latest Analysis
                  </p>
                  <p className="mt-1 truncate font-data text-[14px] font-medium text-[#f0ebf7]">
                    {latest.filename}
                  </p>
                  <p className="mt-1 text-[9px] text-[#70697d]">
                    {new Date(latest.analyzedAt).toLocaleDateString()}{" "}
                    <span className="px-1.5">•</span>
                    {formatSessionTime(latest.analyzedAt)}
                    <span className="px-1.5">•</span>
                    {latest.findings.length}{" "}
                    {latest.findings.length === 1 ? "finding" : "findings"}
                  </p>
                </div>
              </div>

              <div className="relative flex shrink-0 items-center gap-3">
                <div className="hidden rounded-xl border border-white/[0.08] bg-black/20 px-5 py-2.5 text-center sm:block">
                  <div className="font-data text-[18px] font-semibold text-[#f2eef8]">
                    {latest.findings.length}
                  </div>
                  <div className="text-[8px] uppercase tracking-wide text-[#666073]">
                    Findings
                  </div>
                </div>

                <Button
                  type="button"
                  onClick={() => onNavigate("findings")}
                  className="h-11 rounded-xl px-6 shadow-[0_8px_26px_rgba(139,92,246,.25)]"
                >
                  View all findings
                  <ChevronDownIcon className="h-3.5 w-3.5 -rotate-90" />
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex min-h-[92px] items-center justify-between rounded-xl border border-white/[0.08] bg-[#0e0c19]/95 px-5">
              <div>
                <p className="text-[9px] uppercase tracking-[.13em] text-[#777087]">
                  Latest Analysis
                </p>
                <p className="mt-1 text-[12px] text-[#817a8e]">
                  No capture analyzed yet this session.
                </p>
              </div>

              <Button
                type="button"
                onClick={() => onNavigate("analyze")}
                className="h-10 rounded-xl px-5"
              >
                <UploadIcon className="h-4 w-4" />
                Analyze a capture
              </Button>
            </div>
          )}
        </div>

        {backend.kind === "unavailable" && (
          <div className="mt-3 rounded-xl border border-red-500/25 bg-red-500/[0.05] px-4 py-3">
            <p className="text-[11px] text-red-300">
              Could not reach the backend at{" "}
              <span className="font-data">http://127.0.0.1:8000</span>.
            </p>
            <p className="mt-1 text-[9px] text-[#777087]">
              Make sure the backend is running, then refresh this page.
            </p>
          </div>
        )}
      </main>
    </div>
  );
}