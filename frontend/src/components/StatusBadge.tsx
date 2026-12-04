import type { Decision, Severity } from "../types/voiceguard";

const DECISION_STYLES: Record<Decision, string> = {
  ALLOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  FLAG: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  BLOCK: "bg-rose-500/15 text-rose-300 border-rose-500/40",
};

const SEVERITY_STYLES: Record<Severity, string> = {
  LOW: "bg-slate-700/60 text-slate-200 border-slate-600",
  MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  CRITICAL: "bg-rose-600/20 text-rose-300 border-rose-500/50",
};

export function DecisionBadge({ decision }: { decision: Decision }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${DECISION_STYLES[decision]}`}
    >
      {decision}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}
