import { CheckCircle2, Gauge, ShieldX } from "lucide-react";
import type { DashboardSummary } from "../types/voiceguard";

interface AuditIntegrityPanelProps {
  summary: DashboardSummary;
}

export function AuditIntegrityPanel({ summary }: AuditIntegrityPanelProps) {
  const { audit_chain, latency_ms } = summary;
  const partitions = Object.entries(audit_chain.partitions);

  return (
    <div className="flex flex-col justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div>
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            SHA-256 Audit Chain Integrity
          </h2>
          {audit_chain.valid ? (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5" />
              VERIFIED
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/20 px-2.5 py-0.5 text-xs font-semibold text-rose-300">
              <ShieldX className="h-3.5 w-3.5" />
              TAMPER DETECTED
            </span>
          )}
        </div>

        <div className="mt-3 space-y-1.5">
          {partitions.length === 0 ? (
            <p className="text-xs text-slate-400">No audit partitions initialized yet.</p>
          ) : (
            partitions.map(([pid, status]) => (
              <div
                key={pid}
                className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-1.5 text-xs"
              >
                <span className="font-mono text-slate-300">{pid}</span>
                <span className="text-slate-400">
                  {status.checked_count} records ·{" "}
                  <strong className={status.valid ? "text-emerald-400" : "text-rose-400"}>
                    {status.valid ? "Valid" : status.failure_reason || "Broken"}
                  </strong>
                </span>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="border-t border-slate-800 pt-3">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          <Gauge className="h-3.5 w-3.5 text-sky-400" />
          Observed Worker Latency ({latency_ms.sample_count} samples)
        </div>
        {latency_ms.sample_count === 0 ? (
          <p className="mt-2 text-xs text-slate-500">
            No processed events observed in this process yet.
          </p>
        ) : (
          <div className="mt-2 grid grid-cols-3 gap-2 text-center">
            <div className="rounded-lg bg-slate-950/60 p-2">
              <div className="text-[11px] text-slate-400">p50</div>
              <div className="font-mono text-sm font-semibold text-slate-200">
                {latency_ms.p50?.toFixed(2)} ms
              </div>
            </div>
            <div className="rounded-lg bg-slate-950/60 p-2">
              <div className="text-[11px] text-slate-400">p95</div>
              <div className="font-mono text-sm font-semibold text-slate-200">
                {latency_ms.p95?.toFixed(2)} ms
              </div>
            </div>
            <div className="rounded-lg bg-slate-950/60 p-2">
              <div className="text-[11px] text-slate-400">p99</div>
              <div className="font-mono text-sm font-semibold text-slate-200">
                {latency_ms.p99?.toFixed(2)} ms
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
