import { useCallback, useEffect, useState } from "react";
import { AppShell } from "./layout/AppShell";
import type { NavView } from "./layout/Sidebar";
import type { BackendState } from "./layout/TopBar";
import { Overview } from "./pages/Overview";
import { Analyze } from "./pages/Analyze";
import { Findings } from "./pages/Findings";
import { Reports } from "./pages/Reports";
import { Evaluation } from "./pages/Evaluation";
import { fetchHealth } from "./api/health";
import type { SessionAnalysis } from "./session/types";

/**
 * Root component: owns backend connection status, the active nav
 * view, and (Stage 24) the in-memory session analysis history, and
 * renders the matching page inside `AppShell`.
 *
 * Navigation is plain lifted state, not a URL router - Stage 18 has
 * five in-app views and no deep-linking requirement yet (see
 * `layout/Sidebar.tsx`'s docstring for the full reasoning). If a
 * future stage needs shareable/bookmarkable URLs, a router can be
 * introduced then without restructuring this component.
 *
 * Stage 24: `sessionAnalyses` is the smallest architecture that lets
 * `Analyze` and `Findings` share data without either being the
 * other's parent - a plain `useState` array, most-recent-first,
 * populated by `Analyze`'s `onAnalysisComplete` callback and read by
 * `Findings`. No context, no external state library, no router: five
 * views and one shared array don't need more than plain lifted
 * state, the same pattern `activeView`/`backend` already use one
 * level up. It is exactly as ephemeral as they are - lost on refresh,
 * never written anywhere outside this component's React state.
 *
 * Stage 25: `Reports` needs no prop from this component - its own
 * generated-report state is local to itself (see `pages/Reports.tsx`)
 * and deliberately never touches `sessionAnalyses` above.
 */
function App() {
  const [backend, setBackend] = useState<BackendState>({ kind: "loading" });
  const [activeView, setActiveView] = useState<NavView>("overview");
  const [sessionAnalyses, setSessionAnalyses] = useState<SessionAnalysis[]>([]);

  useEffect(() => {
    let cancelled = false;

    fetchHealth()
      .then((health) => {
        if (!cancelled) setBackend({ kind: "connected", health });
      })
      .catch(() => {
        if (!cancelled) setBackend({ kind: "unavailable" });
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const handleAnalysisComplete = useCallback((analysis: SessionAnalysis) => {
    setSessionAnalyses((current) => [analysis, ...current]);
  }, []);

  return (
    <AppShell active={activeView} onNavigate={setActiveView} backend={backend}>
      {activeView === "overview" && (
        <Overview
          backend={backend}
          onNavigate={setActiveView}
          analyses={sessionAnalyses}
        />
      )}
      {activeView === "analyze" && (
        <Analyze
          onAnalysisComplete={handleAnalysisComplete}
          onNavigate={setActiveView}
        />
      )}
      {activeView === "findings" && (
        <Findings analyses={sessionAnalyses} onNavigate={setActiveView} />
      )}
      {activeView === "reports" && <Reports />}
      {activeView === "evaluation" && <Evaluation analyses={sessionAnalyses} />}
    </AppShell>
  );
}

export default App;