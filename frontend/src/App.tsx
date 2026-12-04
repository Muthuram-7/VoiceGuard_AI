import { RefreshCw, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  fetchCallDetail,
  fetchDashboardCalls,
  fetchDashboardSummary,
  type TimeRangeQuery,
} from "./api/client";
import { AuditIntegrityPanel } from "./components/AuditIntegrityPanel";
import { CallDetailPanel } from "./components/CallDetailPanel";
import { CallsTable } from "./components/CallsTable";
import { CriticalAlertsFeed } from "./components/CriticalAlertsFeed";
import { KpiCards } from "./components/KpiCards";
import { RiskDistributionChart } from "./components/RiskDistributionChart";
import { DEMO_CALLS, DEMO_DETAILS, DEMO_SUMMARY } from "./data/demoSample";
import type {
  CallDetailResponse,
  CallSummaryItem,
  DashboardSummary,
  Severity,
} from "./types/voiceguard";

type TimeWindowKey = "ALL" | "15M" | "1H" | "24H";

const WINDOW_DURATIONS_MS: Record<Exclude<TimeWindowKey, "ALL">, number> = {
  "15M": 15 * 60 * 1000,
  "1H": 60 * 60 * 1000,
  "24H": 24 * 60 * 60 * 1000,
};

export default function App() {
  const [demoMode, setDemoMode] = useState(false);
  const [timeWindow, setTimeWindow] = useState<TimeWindowKey>("ALL");
  const [riskFilter, setRiskFilter] = useState<Severity | "ALL">("ALL");

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [calls, setCalls] = useState<CallSummaryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedCallId, setSelectedCallId] = useState<string | null>(null);
  const [detail, setDetail] = useState<CallDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const range: TimeRangeQuery = useMemo(() => {
    if (timeWindow === "ALL") return {};
    const now = Date.now();
    return { startMs: now - WINDOW_DURATIONS_MS[timeWindow], endMs: now };
  }, [timeWindow]);

  const loadDashboard = useCallback(
    async (signal?: AbortSignal) => {
      if (demoMode) {
        setSummary(DEMO_SUMMARY);
        setCalls(
          riskFilter === "ALL"
            ? DEMO_CALLS
            : DEMO_CALLS.filter((c) => c.risk_tier === riskFilter),
        );
        setError(null);
        setLoading(false);
        return;
      }

      setLoading(true);
      try {
        const [sumData, callsData] = await Promise.all([
          fetchDashboardSummary(range, signal),
          fetchDashboardCalls(range, riskFilter, signal),
        ]);
        setSummary(sumData);
        setCalls(callsData);
        setError(null);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load dashboard data.");
      } finally {
        setLoading(false);
      }
    },
    [demoMode, range, riskFilter],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadDashboard(ctrl.signal);
    const timer = window.setInterval(() => {
      if (!demoMode) void loadDashboard();
    }, 5000);
    return () => {
      ctrl.abort();
      window.clearInterval(timer);
    };
  }, [demoMode, loadDashboard]);

  useEffect(() => {
    if (!selectedCallId) {
      setDetail(null);
      setDetailError(null);
      return;
    }

    if (demoMode) {
      setDetail(DEMO_DETAILS[selectedCallId] ?? null);
      setDetailError(
        DEMO_DETAILS[selectedCallId] ? null : "Demo timeline not defined for this sample call.",
      );
      return;
    }

    const ctrl = new AbortController();
    setDetailLoading(true);
    setDetailError(null);
    fetchCallDetail(selectedCallId, ctrl.signal)
      .then((res) => setDetail(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setDetailError(err instanceof Error ? err.message : "Failed to load call detail.");
      })
      .finally(() => setDetailLoading(false));

    return () => ctrl.abort();
  }, [demoMode, selectedCallId]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/20 ring-1 ring-sky-500/40">
              <ShieldCheck className="h-5 w-5 text-sky-400" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-100">
                VoiceGuard AI — Banking Safety &amp; Invariant Monitor
              </h1>
              <p className="text-xs text-slate-400">
                Deterministic Pre-Execution Guardrails · SHA-256 Audit Verification
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(["ALL", "15M", "1H", "24H"] as TimeWindowKey[]).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setTimeWindow(key)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  timeWindow === key
                    ? "bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40"
                    : "bg-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {key === "ALL" ? "All Time" : `Last ${key}`}
              </button>
            ))}

            <button
              type="button"
              onClick={() => setDemoMode((prev) => !prev)}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium transition ${
                demoMode
                  ? "border-amber-500/50 bg-amber-500/20 text-amber-300"
                  : "border-slate-700 bg-slate-800 text-slate-300 hover:border-slate-600"
              }`}
            >
              {demoMode ? "Exit Demo Preview" : "Demo Preview"}
            </button>

            <button
              type="button"
              onClick={() => void loadDashboard()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-medium text-slate-200 hover:border-slate-600"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6">
        {demoMode && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            <strong>DEMO PREVIEW MODE:</strong> Displaying explicitly labeled sample banking
            records, not live backend telemetry.
          </div>
        )}

        {error && !demoMode && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => setDemoMode(true)}
              className="rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 font-medium text-amber-200 hover:bg-amber-500/25"
            >
              View Demo Preview Instead
            </button>
          </div>
        )}

        {loading && !summary ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-12 text-center text-sm text-slate-400">
            Loading VoiceGuard monitoring metrics...
          </div>
        ) : summary ? (
          <>
            <KpiCards summary={summary} />

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
              <div className="lg:col-span-2">
                <RiskDistributionChart summary={summary} />
              </div>
              <AuditIntegrityPanel summary={summary} />
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
              <div className="lg:col-span-2">
                <CallsTable
                  calls={calls}
                  selectedCallId={selectedCallId}
                  riskFilter={riskFilter}
                  onRiskFilterChange={setRiskFilter}
                  onSelectCall={setSelectedCallId}
                />
              </div>
              <CriticalAlertsFeed
                alerts={summary.recent_alerts}
                onSelectCall={setSelectedCallId}
              />
            </div>

            <CallDetailPanel
              detail={detail}
              loading={detailLoading}
              error={detailError}
            />
          </>
        ) : null}
      </main>
    </div>
  );
}
