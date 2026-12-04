export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Decision = "ALLOW" | "FLAG" | "BLOCK";
export type EnforcementStage = "PRE_EXECUTION" | "POST_EXECUTION";
export type ViolationSource = "DETERMINISTIC" | "SEMANTIC_ADVISORY";

export interface AlertRecord {
  alert_id: string;
  call_id: string;
  severity: Severity;
  rule_id: string;
  reason: string;
  risk_score: number;
  timestamp_ms: number;
}

export interface PartitionChainStatus {
  valid: boolean;
  checked_count: number;
  failure_reason: string | null;
  failed_index: number | null;
}

export interface DashboardSummary {
  total_calls: number;
  processed_events: number;
  total_violations: number;
  blocked_tool_calls: number;
  decision_counts: Record<string, number>;
  risk_distribution: Record<string, number>;
  queue_health: {
    running: boolean;
    total_depth: number;
    partitions: Record<string, number>;
    dead_letter_count: number;
  };
  latency_ms: {
    sample_count: number;
    p50: number | null;
    p95: number | null;
    p99: number | null;
  };
  audit_chain: {
    valid: boolean;
    total_partitions: number;
    partitions: Record<string, PartitionChainStatus>;
  };
  recent_alerts: AlertRecord[];
  policy_version: string;
  policy_hash: string;
  currency: string;
}

export interface CallSummaryItem {
  call_id: string;
  risk_score: number;
  risk_tier: Severity;
  total_violations: number;
  critical_count: number;
  reasons: string[];
  updated_at_ms: number;
}

export interface Violation {
  rule_id: string;
  category: string;
  severity: Severity;
  stage: EnforcementStage;
  decision: Decision;
  message: string;
  evidence_redacted: string;
  turn_id: string;
  seq_num: number;
  source: ViolationSource;
}

export interface AuditRecord {
  chain_index: number;
  chain_partition_id: string;
  call_id: string;
  turn_id: string;
  seq_num: number;
  event_type: string;
  event_timestamp_ms: number;
  fsm_state: string;
  decision: Decision;
  risk_score: number;
  violations: Violation[];
  redacted_summary: string;
  policy_version: string;
  policy_hash: string;
  prev_hash: string;
  record_hash: string;
}

export interface CallRiskReport {
  call_id: string;
  risk_score: number;
  risk_tier: Severity;
  total_violations: number;
  critical_count: number;
  attribution: Record<string, number>;
  reasons: string[];
  advisory_notes: string[];
  policy_version: string;
  policy_hash: string;
}

export interface CallDetailResponse {
  risk_report: CallRiskReport;
  timeline: AuditRecord[];
}
