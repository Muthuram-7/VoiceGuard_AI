import { Activity, AlertTriangle, PhoneCall, ShieldAlert, ShieldOff } from "lucide-react";
import type { DashboardSummary } from "../types/voiceguard";

interface KpiCardsProps {
  summary: DashboardSummary;
}

export function KpiCards({ summary }: KpiCardsProps) {
  const { queue_health } = summary;
  const cards = [
    {
      label: "Total Calls Audited",
      value: summary.total_calls.toLocaleString(),
      sub: `Policy v${summary.policy_version} (${summary.currency})`,
      icon: PhoneCall,
      accent: "text-sky-400",
    },
    {
      label: "Events Processed",
      value: summary.processed_events.toLocaleString(),
      sub: `${summary.decision_counts.ALLOW ?? 0} ALLOW · ${summary.decision_counts.FLAG ?? 0} FLAG`,
      icon: Activity,
      accent: "text-emerald-400",
    },
    {
      label: "Safety Violations",
      value: summary.total_violations.toLocaleString(),
      sub: "Deterministic invariant & PII checks",
      icon: AlertTriangle,
      accent: summary.total_violations > 0 ? "text-amber-400" : "text-slate-400",
    },
    {
      label: "Blocked Transactions",
      value: summary.blocked_tool_calls.toLocaleString(),
      sub: "Stopped at pre-execution or flagged post-exec",
      icon: ShieldOff,
      accent: summary.blocked_tool_calls > 0 ? "text-rose-400" : "text-slate-400",
    },
    {
      label: "Queue Health",
      value: queue_health.running ? "Healthy" : "Stopped",
      sub: `Depth: ${queue_health.total_depth} · DLQ: ${queue_health.dead_letter_count}`,
      icon: ShieldAlert,
      accent: queue_health.running ? "text-emerald-400" : "text-rose-400",
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 shadow-sm"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {card.label}
              </span>
              <Icon className={`h-4 w-4 ${card.accent}`} />
            </div>
            <div className="mt-2 text-2xl font-bold text-slate-100">{card.value}</div>
            <p className="mt-1 text-xs text-slate-400">{card.sub}</p>
          </div>
        );
      })}
    </div>
  );
}
