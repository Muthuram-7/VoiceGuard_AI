import { FileCheck2, Lock } from "lucide-react";
import type { CallDetailResponse } from "../types/voiceguard";
import { DecisionBadge, SeverityBadge } from "./StatusBadge";

interface CallDetailPanelProps {
  detail: CallDetailResponse | null;
  loading: boolean;
  error: string | null;
}

export function CallDetailPanel({ detail, loading, error }: CallDetailPanelProps) {
  if (loading) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 text-xs text-slate-400">
        Loading sanitized call verification timeline...
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/20 p-5 text-xs text-rose-300">
        {error}
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center text-xs text-slate-400">
        Select any call above to inspect its FSM progression, risk attribution, and hash-chained
        verification timeline.
      </div>
    );
  }

  const { risk_report, timeline } = detail;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <FileCheck2 className="h-4 w-4 text-sky-400" />
            <h2 className="font-mono text-sm font-semibold text-slate-100">
              {risk_report.call_id}
            </h2>
            <SeverityBadge severity={risk_report.risk_tier} />
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Policy v{risk_report.policy_version} · Risk Score:{" "}
            <strong className="text-slate-200">{risk_report.risk_score}/100</strong> ·{" "}
            {risk_report.total_violations} deterministic violation(s)
          </p>
        </div>
        <span className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2.5 py-1 text-[11px] text-slate-300">
          <Lock className="h-3 w-3 text-emerald-400" />
          PII &amp; Secrets Redacted
        </span>
      </div>

      {risk_report.reasons.length > 0 && (
        <div className="mt-4 space-y-1.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Risk Attribution &amp; Reasons
          </h3>
          {risk_report.reasons.map((reason, idx) => (
            <div
              key={idx}
              className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs text-slate-300"
            >
              {reason}
            </div>
          ))}
        </div>
      )}

      <div className="mt-5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Hash-Chained Verification Timeline ({timeline.length} steps)
        </h3>
        <div className="mt-3 space-y-2.5">
          {timeline.map((step) => (
            <div
              key={`${step.chain_partition_id}-${step.chain_index}`}
              className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                    seq #{step.seq_num}
                  </span>
                  <span className="font-semibold text-slate-200">{step.event_type}</span>
                  <span className="text-slate-400">FSM: {step.fsm_state}</span>
                </div>
                <div className="flex items-center gap-2">
                  <DecisionBadge decision={step.decision} />
                  <span className="font-mono text-[11px] text-slate-400">
                    hash:{step.record_hash.slice(0, 10)}…
                  </span>
                </div>
              </div>
              <p className="mt-1 text-slate-400">{step.redacted_summary}</p>
              {step.violations.length > 0 && (
                <div className="mt-2 space-y-1 border-t border-slate-800/80 pt-2">
                  {step.violations.map((v, vIdx) => (
                    <div key={vIdx} className="flex flex-wrap items-center gap-2 text-[11px]">
                      <SeverityBadge severity={v.severity} />
                      <span className="font-mono text-rose-300">{v.rule_id}</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                        {v.stage}
                      </span>
                      <span className="text-slate-300">{v.message}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
