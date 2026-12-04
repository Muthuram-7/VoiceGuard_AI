import { Bell } from "lucide-react";
import type { AlertRecord } from "../types/voiceguard";
import { SeverityBadge } from "./StatusBadge";

interface CriticalAlertsFeedProps {
  alerts: AlertRecord[];
  onSelectCall: (callId: string) => void;
}

export function CriticalAlertsFeed({ alerts, onSelectCall }: CriticalAlertsFeedProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-300">
          <Bell className="h-4 w-4 text-rose-400" />
          Recent Safety Alerts
        </h2>
        <span className="text-xs text-slate-400">{alerts.length} shown</span>
      </div>

      {alerts.length === 0 ? (
        <div className="mt-4 rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
          No safety alerts triggered in the selected window.
        </div>
      ) : (
        <div className="mt-4 max-h-80 space-y-2.5 overflow-y-auto pr-1">
          {alerts.map((alert) => (
            <button
              key={alert.alert_id}
              type="button"
              onClick={() => onSelectCall(alert.call_id)}
              className="w-full rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-left transition hover:border-slate-600"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={alert.severity} />
                  <span className="font-mono text-xs font-semibold text-slate-200">
                    {alert.rule_id}
                  </span>
                </div>
                <span className="text-[11px] text-slate-400">
                  {new Date(alert.timestamp_ms).toLocaleTimeString()}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-300">{alert.reason}</p>
              <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-500">
                <span>Call: {alert.call_id}</span>
                <span>Risk: {alert.risk_score}/100</span>
              </div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
