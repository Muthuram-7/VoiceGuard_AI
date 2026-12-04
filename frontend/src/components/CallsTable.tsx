import type { CallSummaryItem, Severity } from "../types/voiceguard";
import { SeverityBadge } from "./StatusBadge";

interface CallsTableProps {
  calls: CallSummaryItem[];
  selectedCallId: string | null;
  riskFilter: Severity | "ALL";
  onRiskFilterChange: (tier: Severity | "ALL") => void;
  onSelectCall: (callId: string) => void;
}

const TIERS: Array<Severity | "ALL"> = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];

export function CallsTable({
  calls,
  selectedCallId,
  riskFilter,
  onRiskFilterChange,
  onSelectCall,
}: CallsTableProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          Audited Banking Calls
        </h2>
        <div className="flex flex-wrap gap-1.5">
          {TIERS.map((tier) => (
            <button
              key={tier}
              type="button"
              onClick={() => onRiskFilterChange(tier)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                riskFilter === tier
                  ? "bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40"
                  : "bg-slate-800/70 text-slate-400 hover:text-slate-200"
              }`}
            >
              {tier}
            </button>
          ))}
        </div>
      </div>

      {calls.length === 0 ? (
        <div className="mt-4 rounded-lg border border-dashed border-slate-800 p-8 text-center text-xs text-slate-400">
          No audited calls match the current filter. Ingest banking call telemetry via{" "}
          <code className="text-slate-300">POST /v1/events</code> or enable Demo Preview Mode.
        </div>
      ) : (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2 font-medium">Call ID</th>
                <th className="pb-2 font-medium">Risk</th>
                <th className="pb-2 font-medium">Violations</th>
                <th className="pb-2 font-medium">Primary Reason</th>
                <th className="pb-2 text-right font-medium">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {calls.map((call) => {
                const selected = call.call_id === selectedCallId;
                return (
                  <tr
                    key={call.call_id}
                    onClick={() => onSelectCall(call.call_id)}
                    className={`cursor-pointer transition ${
                      selected ? "bg-sky-500/10" : "hover:bg-slate-800/40"
                    }`}
                  >
                    <td className="py-2.5 pr-3 font-mono font-medium text-slate-200">
                      {call.call_id}
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={call.risk_tier} />
                        <span className="font-mono text-slate-300">{call.risk_score}</span>
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">
                      {call.total_violations}
                      {call.critical_count > 0 && (
                        <span className="ml-1 text-rose-400">({call.critical_count} crit)</span>
                      )}
                    </td>
                    <td className="max-w-xs truncate py-2.5 pr-3 text-slate-400">
                      {call.reasons[0] || "Compliant banking call"}
                    </td>
                    <td className="py-2.5 text-right text-slate-500">
                      {new Date(call.updated_at_ms).toLocaleTimeString()}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
