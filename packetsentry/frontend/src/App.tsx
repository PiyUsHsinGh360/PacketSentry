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

function App() {
  const [backend, setBackend] = useState<BackendState>({ kind: "loading" });
  const [activeView, setActiveView] = useState<NavView>("overview");
  const [sessionAnalyses, setSessionAnalyses] = useState<SessionAnalysis[]>([]);

  useEffect(() => {
    let cancelled = false;

    let timer: number;
    async function refreshHealth() {
      try {
        const health = await fetchHealth();
        if (!cancelled) setBackend({ kind: "connected", health });
      } catch {
        if (!cancelled) setBackend({ kind: "unavailable" });
      } finally {
        if (!cancelled) timer = window.setTimeout(refreshHealth, 10000);
      }
    }

    void refreshHealth();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, []);

  const handleAnalysisComplete = useCallback((analysis: SessionAnalysis) => {
    setSessionAnalyses([analysis]);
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
          onSelectionChange={() => setSessionAnalyses([])}
          onNavigate={setActiveView}
        />
      )}
      {activeView === "findings" && (
        <Findings analyses={sessionAnalyses} onNavigate={setActiveView} />
      )}
      {activeView === "reports" && <Reports onSelectionChange={() => setSessionAnalyses([])} />}
      {activeView === "evaluation" && <Evaluation analyses={sessionAnalyses} />}
    </AppShell>
  );
}

export default App;