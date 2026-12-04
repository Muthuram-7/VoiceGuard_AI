import type { DashboardSummary } from "../types/voiceguard";

interface RiskDistributionChartProps {
  summary: DashboardSummary;
}

const RISK_BARS = [
  { key: "CRITICAL", label: "Critical (80–100)", color: "bg-rose-500" },
  { key: "HIGH", label: "High (50–79)", color: "bg-orange-500" },
  { key: "MEDIUM", label: "Medium (25–49)", color: "bg-amber-400" },
  { key: "LOW", label: "Low (0–24)", color: "bg-emerald-500" },
] as const;

const DECISION_BARS = [
  { key: "ALLOW", label: "ALLOW", color: "bg-emerald-500" },
  { key: "FLAG", label: "FLAG", color: "bg-amber-400" },
  { key: "BLOCK", label: "BLOCK", color: "bg-rose-500" },
] as const;

export function RiskDistributionChart({ summary }: RiskDistributionChartProps) {
  const totalCalls = Math.max(
    1,
    Object.values(summary.risk_distribution).reduce((acc, v) => acc + v, 0),
  );
  const totalDecisions = Math.max(
    1,
    Object.values(summary.decision_counts).reduce((acc, v) => acc + v, 0),
  );

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
        Risk &amp; Enforcement Distribution
      </h2>

      <div className="mt-4 grid grid-cols-1 gap-6 md:grid-cols-2">
        <div className="space-y-3">
          <p className="text-xs font-medium text-slate-400">Call Risk Tiers</p>
          {RISK_BARS.map((tier) => {
            const count = summary.risk_distribution[tier.key] ?? 0;
            const pct = summary.total_calls === 0 ? 0 : Math.round((count / totalCalls) * 100);
            return (
              <div key={tier.key}>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="text-slate-300">{tier.label}</span>
                  <span className="font-mono text-slate-400">
                    {count} ({pct}%)
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full ${tier.color} transition-all`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>

        <div className="space-y-3">
          <p className="text-xs font-medium text-slate-400">Turn Enforcement Decisions</p>
          {DECISION_BARS.map((dec) => {
            const count = summary.decision_counts[dec.key] ?? 0;
            const pct =
              summary.processed_events === 0 ? 0 : Math.round((count / totalDecisions) * 100);
            return (
              <div key={dec.key}>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="font-semibold text-slate-200">{dec.label}</span>
                  <span className="font-mono text-slate-400">
                    {count} ({pct}%)
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full ${dec.color} transition-all`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
