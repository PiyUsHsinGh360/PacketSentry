import { StatusIndicator } from "../design-system/StatusIndicator";
import { MenuIcon } from "../design-system/icons/MenuIcon";
import { CloseIcon } from "../design-system/icons/CloseIcon";
import { SIDEBAR_ID } from "./Sidebar";
import type { HealthResponse } from "../api/health";

export type BackendState = { kind: "loading" } | { kind: "connected"; health: HealthResponse } | { kind: "unavailable" };

interface TopBarProps { backend: BackendState; navOpen: boolean; onToggleNav: () => void; }

function PacketSentryMark() {
  return (
    <span aria-hidden="true" className="relative flex h-8 w-8 shrink-0 items-center justify-center">
      <svg viewBox="0 0 36 36" className="h-8 w-8" fill="none">
        <defs>
          <linearGradient id="ps-logo-gradient" x1="4" y1="4" x2="32" y2="32">
            <stop offset="0%" stopColor="#a75a29" />
            <stop offset="55%" stopColor="#d18a38" />
            <stop offset="100%" stopColor="#edb04c" />
          </linearGradient>
        </defs>
        <path d="M18 2.8 31.5 8v10.8c0 7.3-5.1 12.3-13.5 15C9.6 31.1 4.5 26.1 4.5 18.8V8L18 2.8Z" fill="url(#ps-logo-gradient)" />
        <path d="M18 8.3 26.2 11.5v7.1c0 4.6-3 7.8-8.2 9.7-5.2-1.9-8.2-5.1-8.2-9.7v-7.1L18 8.3Z" fill="#0d0b0c" fillOpacity=".94" />
        <path d="m13.4 17.9 3.1 3.1 6.5-6.4" stroke="#e5b766" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  );
}

export function TopBar({ backend, navOpen, onToggleNav }: TopBarProps) {
  return (
    <header className="relative z-50 flex h-14 shrink-0 items-center justify-between border-b border-[#d8b27c]/[0.07] bg-[#0d0b0c]/96 px-4 shadow-[0_8px_30px_rgba(0,0,0,.2)] backdrop-blur-xl sm:px-5">
      <div className="flex min-w-0 items-center gap-2.5">
        <button type="button" onClick={onToggleNav} aria-expanded={navOpen} aria-controls={SIDEBAR_ID} aria-label={navOpen ? "Close navigation" : "Open navigation"} className="rounded-md p-1.5 text-[#756d69] transition-colors hover:bg-white/[0.04] hover:text-[#eee7df] focus:outline-none focus:ring-2 focus:ring-[#d98a3a]/35 md:hidden">
          {navOpen ? <CloseIcon className="h-5 w-5" /> : <MenuIcon className="h-5 w-5" />}
        </button>
        <PacketSentryMark />
        <div className="min-w-0">
          <h1 className="truncate text-[14px] font-semibold tracking-[-0.015em] text-[#eee7df]">PacketSentry</h1>
          <p className="hidden text-[7px] uppercase tracking-[.16em] text-[#5f5855] sm:block">Offline security analysis</p>
        </div>
      </div>

      <div className="flex shrink-0 items-center">
        <div className="flex h-8.5 items-center gap-2 rounded-full border border-[#d8b27c]/[0.09] bg-white/[0.018] px-3.5 shadow-[inset_0_0_18px_rgba(255,255,255,.01)]">
          <span className="text-[8px] font-medium uppercase tracking-[.13em] text-[#6c6562]">Backend</span>
          {backend.kind === "loading" && <StatusIndicator status="loading" />}
          {backend.kind === "connected" && <StatusIndicator status="connected" />}
          {backend.kind === "unavailable" && <StatusIndicator status="unavailable" />}
        </div>
      </div>
    </header>
  );
}
